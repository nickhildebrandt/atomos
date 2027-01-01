// SPDX-License-Identifier: Apache-2.0

//! The rule of a hard need (REQ-BUILD-794): no unit the unit builder placed
//! hard-needs a unit the image does not hold.

use atomos_engine::audit;
use atomos_modulekit::rootfs::{Entry, Rootfs};

use super::{SHIPPED, WRITTEN, unit_files};

/// Where a person's manager reads the units a package ships.
const PERSONS: &str = "/usr/lib/systemd/user";

/// A tree of the package's `shipped` files, each a path and its text, and of
/// `placed`, each a path and its text -- a link where the text begins with
/// `->` -- placed as the unit builder places them.
fn placed_with(shipped: &[(&str, &str)], placed: &[(&str, &str)]) -> Rootfs {
    let mut tree = unit_files(shipped);
    for (path, text) in placed {
        let entry = match text.strip_prefix("->") {
            Some(target) => Entry::symlink(target),
            None => Entry::file(*text, 0o644),
        };
        tree.place_unit(path, entry, super::granted())
            .expect("placed as the unit builder places");
    }
    tree
}

/// A need the rule names: the file, how it is said, the name, and what
/// systemd says as it fails the start.
type Named = (String, String, String, String);

/// What the rule names of `tree`: each need it refuses, in its order; the
/// first of them is what the finished image's audit refuses.
fn unheld_by(tree: &Rootfs) -> Vec<Named> {
    let named: Vec<Named> = audit::unheld_needs(tree)
        .into_iter()
        .map(|carried| match carried {
            audit::Carries::Unheld {
                file,
                said,
                name,
                fails,
            } => (file, said, name, fails),
            other => panic!("named as something else: {}", atomos_error::said(&other)),
        })
        .collect();
    match (audit::every_hard_need_is_held(tree), named.first()) {
        (Ok(()), None) => {}
        (
            Err(audit::Carries::Unheld {
                file,
                said,
                name,
                fails,
            }),
            Some(first),
        ) => {
            assert_eq!(&(file, said, name, fails), first);
        }
        (said, first) => panic!("the rule and its list differ: {said:?}, {first:?}"),
    }
    named
}

/// Each of `needs` -- a file, under the machine's directory where it says
/// no other, how it says the need, and the name -- as the rule names it:
/// with what systemd says as it fails, the name masked where it begins so.
fn needs_refused(needs: &[(&str, &str, &str)]) -> Vec<Named> {
    needs
        .iter()
        .map(|(file, said, name)| {
            let file = if file.starts_with('/') {
                (*file).to_owned()
            } else {
                format!("{WRITTEN}/{file}")
            };
            let fails = if name.starts_with("masked") {
                format!("Unit {name} is masked.")
            } else {
                format!("Unit {name} not found.")
            };
            (file, (*said).to_owned(), (*name).to_owned(), fails)
        })
        .collect()
}

/// A unit's file of `lines` in its `[Unit]` section.
fn needing(lines: &str) -> String {
    format!("[Unit]\nDescription=x\n{lines}\n[Service]\nExecStart=/usr/bin/true\n")
}

/// Verifies: REQ-BUILD-794. Requirement: a unit atomos laid that hard-needs
/// a unit the image holds is admitted, by each kind of holding. Technique:
/// partition -- a package's unit, one the builder placed, a package's
/// alias by a relative link, a mount unit whose name holds an escape, an
/// instance of a template the image has, an instance whose own file it
/// has, a device, a template's need of an instance of its own instance,
/// and a person's unit held by the person's manager's directories; a soft
/// need of nothing (`Wants=`); and what the builder places that names no
/// need -- a link of a `.wants` directory, a preset. Oracle: specification
/// (systemd.unit(5): `Requires=`, `Requisite=`, `BindsTo=` and a
/// `.requires` link are hard, `Wants=` soft, a unit is found by the first
/// entry of its name along the load path, a unit's name holds its escapes;
/// a device unit is made by udev, never a file).
#[test]
fn a_hard_need_the_image_holds_is_admitted_by_each_kind_of_holding() {
    let shipped = [
        (
            format!("{SHIPPED}/sysinit.target"),
            "[Unit]\nDescription=s\n".to_owned(),
        ),
        (format!("{SHIPPED}/getty@.service"), needing("")),
        (format!("{SHIPPED}/side@.service"), needing("")),
        (
            format!("{PERSONS}/graphical-session.target"),
            "[Unit]\nDescription=g\n".to_owned(),
        ),
    ];
    let shipped: Vec<(&str, &str)> = shipped
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let own = needing(
        "Requires=sysinit.target atomos-other.service atomos-one@atomos-own.service\n\
         Requires=autovt@tty2.service srv-my\\x2ddata.mount\n\
         Requisite=getty@tty1.service\nBindsTo=sys-subsystem-net-devices-uplink.device\n\
         Wants=nothing.service\n",
    );
    let template = needing("Requires=side@%i.service\nBindsTo=%p-other.service\n");
    let placed = [
        (format!("{WRITTEN}/atomos-own.service"), own),
        (format!("{WRITTEN}/atomos-other.service"), needing("")),
        // An instance's own file, of a template the image has none of.
        (
            format!("{WRITTEN}/atomos-one@atomos-own.service"),
            needing(""),
        ),
        (format!("{WRITTEN}/atomos@.service"), template),
        (
            format!("{WRITTEN}/boot-complete.target.requires/atomos-other.service"),
            "->../atomos-other.service".to_owned(),
        ),
        (
            format!("{PERSONS}/desk.service"),
            needing("BindsTo=graphical-session.target\n"),
        ),
        (
            format!("{WRITTEN}/srv-my\\x2ddata.mount"),
            "[Mount]\nWhat=data/my-data\nWhere=/srv/my-data\n".to_owned(),
        ),
        (
            format!("{WRITTEN}/multi-user.target.wants/atomos-own.service"),
            "->../atomos-own.service".to_owned(),
        ),
        (
            "/etc/systemd/system-preset/90-atomos.preset".to_owned(),
            "enable atomos-own.service\n".to_owned(),
        ),
    ];
    let placed: Vec<(&str, &str)> = placed
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let mut tree = placed_with(&shipped, &placed);
    // A package's alias, as Debian's systemd ships `autovt@.service`: a
    // link by a relative target.
    let alias = format!("{SHIPPED}/autovt@.service");
    super::laid_links(&mut tree, &[(alias.as_str(), "getty@.service")]);
    assert_eq!(unheld_by(&tree), []);
}

/// Verifies: REQ-BUILD-794. Requirement: a unit atomos laid that hard-needs
/// a unit the image does not hold is refused, naming the file, how it says
/// the need, and the name. Technique: partition -- each hard key, a value
/// of two names one of which is held, a drop-in over a package's unit, a
/// link of a `.requires` directory, an instance whose template is missing,
/// a unit masked, masked before a package's file of it, and laid empty --
/// which systemd takes for a mask --, a template's
/// need of a name only the machine fills in, and a person's unit whose need
/// only the machine's manager holds; error guessing -- an empty
/// assignment, which takes nothing back, and a specifier systemd does not
/// know. Oracle: specification (systemd.unit(5): a dependency list cannot
/// be reset; the first entry of a name along the load path decides; each
/// manager reads its own directories).
#[test]
fn a_hard_need_the_image_does_not_hold_is_refused_with_its_file_and_its_name() {
    let shipped = [
        (
            format!("{SHIPPED}/package.service"),
            needing("Requires=never-there.service\n"),
        ),
        (
            format!("{SHIPPED}/basic.target"),
            "[Unit]\nDescription=b\n".to_owned(),
        ),
        (
            format!("{SHIPPED}/graphical-session.target"),
            "[Unit]\nDescription=only the machine's\n".to_owned(),
        ),
        (format!("{SHIPPED}/masked-over.service"), needing("")),
    ];
    let shipped: Vec<(&str, &str)> = shipped
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let placed = [
        (
            format!("{WRITTEN}/atomos-a.service"),
            needing("Requires=basic.target atomos-pool-key-state.service\nRequires=\n"),
        ),
        (
            format!("{WRITTEN}/atomos-b.service"),
            needing("Requisite=gone.service\nBindsTo=gone.socket\n"),
        ),
        (
            format!("{WRITTEN}/package.service.d/10-atomos.conf"),
            "[Unit]\nRequires=atomos-gone.service\n".to_owned(),
        ),
        // Read by nobody: systemd reads a drop-in named `*.conf` alone.
        (
            format!("{WRITTEN}/package.service.d/notes.txt"),
            "[Unit]\nRequires=unread.service\n".to_owned(),
        ),
        (
            format!("{WRITTEN}/boot-complete.target.requires/atomos-check.service"),
            "->../atomos-check.service".to_owned(),
        ),
        (
            format!("{WRITTEN}/atomos-c.service"),
            needing(
                "Requires=missing@one.service masked.service masked-over.service \
                 masked-empty.service\n",
            ),
        ),
        (
            format!("{WRITTEN}/masked.service"),
            "->/dev/null".to_owned(),
        ),
        (
            format!("{WRITTEN}/masked-over.service"),
            "->/dev/null".to_owned(),
        ),
        // A unit laid empty to fill the name: systemd loads it as masked.
        (format!("{WRITTEN}/masked-empty.service"), String::new()),
        (
            format!("{WRITTEN}/atomos@.service"),
            needing("Requires=%H.service %z.service\n"),
        ),
        (
            format!("{PERSONS}/desk.service"),
            needing("BindsTo=graphical-session.target\n"),
        ),
    ];
    let placed: Vec<(&str, &str)> = placed
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let desk = format!("{PERSONS}/desk.service");
    let needs = [
        (
            "atomos-a.service",
            "Requires=",
            "atomos-pool-key-state.service",
        ),
        ("atomos-b.service", "Requisite=", "gone.service"),
        ("atomos-b.service", "BindsTo=", "gone.socket"),
        ("atomos-c.service", "Requires=", "missing@one.service"),
        ("atomos-c.service", "Requires=", "masked.service"),
        ("atomos-c.service", "Requires=", "masked-over.service"),
        ("atomos-c.service", "Requires=", "masked-empty.service"),
        ("atomos@.service", "Requires=", "%H.service"),
        ("atomos@.service", "Requires=", "%z.service"),
        (
            "boot-complete.target.requires/atomos-check.service",
            "boot-complete.target.requires/",
            "atomos-check.service",
        ),
        (
            "package.service.d/10-atomos.conf",
            "Requires=",
            "atomos-gone.service",
        ),
        (desk.as_str(), "BindsTo=", "graphical-session.target"),
    ];
    assert_eq!(
        unheld_by(&placed_with(&shipped, &placed)),
        needs_refused(&needs)
    );
}

/// Verifies: REQ-BUILD-794. Requirement: the finished image's audit refuses
/// a hard need it does not hold, and says what fails. Technique: scenario
/// -- a target the builder placed that needs a pool's key unit beside its
/// import, as the studio router's backup did (assurance-r14-1), the one
/// unit of a tree: a target, which the audit's rules of services do not
/// read. Oracle: systemd's words for the failure the router's journal held
/// ("Unit atomos-pool-key-state.service not found").
#[test]
fn the_finished_image_is_refused_a_unit_that_needs_what_it_does_not_hold() {
    let import = format!("{SHIPPED}/atomos-pool-import-state.service");
    let target = format!("{WRITTEN}/atomos-backed-up.target");
    let tree = placed_with(
        &[(import.as_str(), "[Unit]\nDescription=i\n")],
        &[(
            target.as_str(),
            "[Unit]\nDescription=backed up\nRequires=atomos-pool-import-state.service \
             atomos-pool-key-state.service\n",
        )],
    );
    let Err(carries) = audit::fit_to_ship(&tree) else {
        panic!("a unit that needs what the image does not hold is refused");
    };
    let said = carries.to_string();
    for part in [
        "\"/etc/systemd/system/atomos-backed-up.target\"",
        "needs atomos-pool-key-state.service by Requires=",
        "\"Unit atomos-pool-key-state.service not found.\"",
    ] {
        assert!(said.contains(part), "{part} in {said}");
    }
}
