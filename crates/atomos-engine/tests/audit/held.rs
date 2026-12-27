// SPDX-License-Identifier: Apache-2.0

//! The rule of a boot held by a card (decision 0086): no unit the boot
//! waits for waits for a network card's device -- directly, or through the
//! units started after it -- so that a missing card fails no boot and holds
//! none.

use atomos_engine::audit;

use super::{SHIPPED, WRITTEN, unit_files};

/// What the rule of a boot held by a card says of a tree of `files`: the
/// unit, the target it holds and the device it waits for, or nothing.
fn held_by_a_card(files: &[(&str, &str)]) -> Option<(String, &'static str, String)> {
    match audit::no_boot_target_waits_for_a_card(&unit_files(files)) {
        Ok(()) => None,
        Err(audit::Carries::HoldsTheBoot {
            unit,
            target,
            device,
        }) => Some((unit, target, device)),
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    }
}

/// Where a link that starts `unit` with `target` is.
fn wanted_by(target: &str, unit: &str) -> String {
    format!("{WRITTEN}/{target}.wants/{unit}")
}

/// The update receiver's socket on `lan`, as the builds of 2026-12-26
/// wrote it first and as it is mended, and what starts it.
struct Receiver {
    /// Where its file is.
    socket: String,
    /// The name it is started by.
    name: String,
    /// Where the drop-in is by which its card's device upholds it.
    upheld: String,
    /// That drop-in.
    upholding: &'static str,
    /// The socket as it was first written: ordered before
    /// `sockets.target` by its defaults.
    first: String,
    /// The socket mended: ordered before no target of the boot.
    mended: String,
    /// The device of its card.
    card: String,
}

impl Receiver {
    fn on_lan() -> Self {
        let listening = "[Socket]\nListenStream=7443\nBindToDevice=lan\nAccept=yes\n";
        Self {
            socket: format!("{WRITTEN}/atomos-update-receive@lan.socket"),
            name: "atomos-update-receive@lan.socket".to_owned(),
            upheld: format!(
                "{WRITTEN}/sys-subsystem-net-devices-lan.device.d/\
                 10-atomos-upholds-atomos-update-receive.conf"
            ),
            upholding: "[Unit]\nUpholds=atomos-update-receive@lan.socket\n",
            first: format!("[Unit]\nDescription=x\n\n{listening}"),
            mended: format!(
                "[Unit]\nDefaultDependencies=no\nRequires=sysinit.target\n\
                 After=sysinit.target nftables.service\nConflicts=shutdown.target\n\
                 Before=shutdown.target\n\n{listening}"
            ),
            card: "sys-subsystem-net-devices-lan.device".to_owned(),
        }
    }
}

/// Verifies: decision 0086, a missing card fails no boot -- and holds none.
/// Technique: the update receiver's socket as the builds of 2026-12-26
/// wrote it first (ordered before `sockets.target` by its defaults, bound
/// to its card, upheld by its card's device) as the breaker, beside its
/// mended form and beside the same file nothing starts, a drop-in
/// undoing the mend. Oracle: the booted test of
/// 2026-12-26 whose `basic.target` waited for `admin`'s device to time
/// out.
#[test]
fn no_unit_the_boot_waits_for_waits_for_a_card() {
    let Receiver {
        socket,
        name,
        upheld,
        upholding,
        first,
        mended,
        card,
    } = Receiver::on_lan();
    let drop_in = format!("{WRITTEN}/atomos-update-receive@lan.socket.d/50-early.conf");
    // The breaker: the socket as it was, started by its device.
    assert_eq!(
        held_by_a_card(&[(&socket, &first), (&upheld, upholding)]),
        Some((name.clone(), "sockets.target", card.clone()))
    );
    // The same file nothing starts holds nothing.
    assert_eq!(held_by_a_card(&[(&socket, &first)]), None);
    // The mend, and a card that is not a network's.
    assert_eq!(
        held_by_a_card(&[(&socket, &mended), (&upheld, upholding)]),
        None
    );
    let service = format!("{WRITTEN}/site.service");
    let site = wanted_by("multi-user.target", "site.service");
    assert_eq!(
        held_by_a_card(&[
            (
                &service,
                "[Unit]\nDefaultDependencies=no\nAfter=dev-sda.device\nBefore=basic.target\n\
                 [Service]\nExecStart=/usr/bin/true\n"
            ),
            (&site, "")
        ]),
        None
    );
    // Said again by a drop-in, the mend is undone.
    assert_eq!(
        held_by_a_card(&[
            (&socket, &mended),
            (&upheld, upholding),
            (&drop_in, "[Unit]\nBefore=sockets.target\n")
        ]),
        Some((name.clone(), "sockets.target", card.clone()))
    );
    // Through the whole audit, the refusal says what to write instead.
    let refused = unit_files(&[(&socket, &first), (&upheld, upholding)]);
    let said = atomos_error::said(&audit::fit_to_ship(&refused).expect_err("refused"));
    assert!(said.contains("DefaultDependencies=no"), "{said}");
}

/// Verifies: decision 0086 through the units between. Technique: a
/// started service after the receiver's socket, bound to a card, before a
/// target after the boot, and upholding the socket alone, each beside the
/// same tree with the socket nothing starts. Oracle: systemd.unit(5) --
/// `After=` and `BindsTo=` wait, `Upholds=` starts and waits for nothing.
#[test]
fn a_started_unit_after_one_that_waits_for_a_card_waits_with_it() {
    let Receiver {
        socket,
        upheld,
        upholding,
        first,
        mended,
        card,
        ..
    } = Receiver::on_lan();
    // A started service ordered after the mended socket and before the
    // boot, and one bound to a card's device, wait as well; a dash in a
    // name is escaped as systemd names the device. The socket the service
    // is ordered after is held through it as well; the first by name is
    // told.
    let late = format!("{WRITTEN}/after-the-receiver.service");
    let started_late = wanted_by("basic.target", "after-the-receiver.service");
    let late_name = "after-the-receiver.service".to_owned();
    assert_eq!(
        held_by_a_card(&[
            (&socket, &mended),
            (&upheld, upholding),
            (
                &late,
                "[Unit]\nDefaultDependencies=no\nAfter=atomos-update-receive@lan.socket\n\
                 Before=basic.target\n[Service]\nExecStart=/usr/bin/true\n"
            ),
            (&started_late, ""),
        ]),
        Some((late_name.clone(), "basic.target", card.clone()))
    );
    // Ordered after a socket nothing starts, it waits for no card.
    assert_eq!(
        held_by_a_card(&[
            (&socket, &first),
            (
                &late,
                "[Unit]\nDefaultDependencies=no\nAfter=atomos-update-receive@lan.socket\n\
                 Before=basic.target\n[Service]\nExecStart=/usr/bin/true\n"
            ),
            (&started_late, ""),
        ]),
        None
    );
    assert_eq!(
        held_by_a_card(&[
            (
                &late,
                "[Unit]\nDefaultDependencies=no\nBindsTo=sys-subsystem-net-devices-wan\\x2dtwo.device\n\
                 Before=network-pre.target\n[Service]\nExecStart=/usr/bin/true\n"
            ),
            (&started_late, ""),
        ]),
        Some((
            late_name.clone(),
            "network-pre.target",
            "sys-subsystem-net-devices-wan\\x2dtwo.device".to_owned()
        ))
    );
    // Before what only comes after the boot, it holds nothing else.
    assert_eq!(
        held_by_a_card(&[
            (
                &late,
                "[Unit]\nAfter=sys-subsystem-net-devices-lan.device\nBefore=multi-user.target\n\
                 [Service]\nExecStart=/usr/bin/true\n"
            ),
            (&started_late, ""),
        ]),
        None
    );
    let dashed = format!("{WRITTEN}/atomos-update-receive@wan-two.socket");
    let dashed_upheld = format!(
        "{WRITTEN}/sys-subsystem-net-devices-wan\\x2dtwo.device.d/10-atomos-upholds-atomos-update-receive.conf"
    );
    assert_eq!(
        held_by_a_card(&[
            (
                &dashed,
                "[Socket]\nListenStream=7443\nBindToDevice=wan-two\n"
            ),
            (
                &dashed_upheld,
                "[Unit]\nUpholds=atomos-update-receive@wan-two.socket\n"
            ),
        ]),
        Some((
            "atomos-update-receive@wan-two.socket".to_owned(),
            "sockets.target",
            "sys-subsystem-net-devices-wan\\x2dtwo.device".to_owned()
        ))
    );
    // Upholding a unit that waits is not waiting for it.
    assert_eq!(
        held_by_a_card(&[
            (&socket, &mended),
            (
                &late,
                "[Unit]\nDefaultDependencies=no\nUpholds=atomos-update-receive@lan.socket\n\
                 Before=basic.target\n[Service]\nExecStart=/usr/bin/true\n"
            ),
            (&started_late, ""),
        ]),
        None
    );
}

/// Verifies: decision 0086 through the units between, told by the unit
/// that waits. Technique: the mended socket upheld by its card, a later
/// started service after it and before `basic.target`. Oracle:
/// systemd.unit(5): the socket's start job is one `basic.target` waits for
/// through the service.
#[test]
fn a_unit_that_waits_for_a_card_is_held_through_the_units_after_it() {
    let Receiver {
        socket,
        upheld,
        upholding,
        mended,
        card,
        ..
    } = Receiver::on_lan();
    // A socket that waits, held through a later unit before the boot: the
    // socket, first by name, is told by the target the chain reaches.
    let later = format!("{WRITTEN}/zz-after-the-receiver.service");
    assert_eq!(
        held_by_a_card(&[
            (&socket, &mended),
            (&upheld, upholding),
            (
                &later,
                "[Unit]\nDefaultDependencies=no\nAfter=atomos-update-receive@lan.socket\n\
                 Before=basic.target\n[Service]\nExecStart=/usr/bin/true\n"
            ),
            (
                &wanted_by("basic.target", "zz-after-the-receiver.service"),
                ""
            ),
        ]),
        Some((
            "atomos-update-receive@lan.socket".to_owned(),
            "basic.target",
            card.clone()
        ))
    );
}

/// Verifies: decision 0086 over what the image starts, not every file it
/// carries. Technique: Debian's `wpa_supplicant-nl80211@.service` of
/// trixie (wpasupplicant 2:2.10-24+deb13u2), which a package ships for an
/// administrator to enable on one card, three ways: lying unused, its
/// instance started by a link, and started by a udev rule for every card
/// it names by its kernel's name -- each with its breaker, the same tree
/// without what starts it. Oracle: the bluetooth image the look of
/// 2026-12-26 refused for the unused template; systemd.unit(5) and
/// udev(7)'s `SYSTEMD_WANTS`.
#[test]
fn a_template_holds_the_boot_only_where_something_starts_it() {
    let template = format!("{SHIPPED}/wpa_supplicant-nl80211@.service");
    // As trixie's wpasupplicant 2:2.10-24+deb13u2 ships it, its comment
    // left out; the package enables wpa_supplicant.service alone, which
    // NetworkManager asks over the bus, and starts no template itself.
    let unit = "[Unit]\n\
                Description=WPA supplicant daemon (interface- and nl80211 driver-specific version)\n\
                Requires=sys-subsystem-net-devices-%i.device\n\
                After=sys-subsystem-net-devices-%i.device\n\
                Before=network.target\nWants=network.target\n\n\
                [Service]\nType=simple\n\
                ExecStart=/usr/sbin/wpa_supplicant -c/etc/wpa_supplicant/wpa_supplicant-nl80211-%I.conf \
                -Dnl80211 -i%I\nExecReload=/bin/kill -HUP $MAINPID\n\n\
                [Install]\nWantedBy=multi-user.target\n";
    // Lying unused: let through.
    assert_eq!(held_by_a_card(&[(&template, unit)]), None);
    // Its instance started by a link: refused, by the instance's own card.
    let link = wanted_by("multi-user.target", "wpa_supplicant-nl80211@wlan0.service");
    assert_eq!(
        held_by_a_card(&[(&template, unit), (&link, "")]),
        Some((
            "wpa_supplicant-nl80211@wlan0.service".to_owned(),
            "network.target",
            "sys-subsystem-net-devices-wlan0.device".to_owned()
        ))
    );
    // Started by a udev rule for every wireless card: refused, as its
    // template, the card the rule's device.
    let rule = "/usr/lib/udev/rules.d/80-wifi.rules";
    let starting = "SUBSYSTEM==\"net\", KERNEL==\"wlan*\", \
                    ENV{SYSTEMD_WANTS}+=\"wpa_supplicant-nl80211@$kernel.service\"\n";
    assert_eq!(
        held_by_a_card(&[(&template, unit), (rule, starting)]),
        Some((
            "wpa_supplicant-nl80211@.service".to_owned(),
            "network.target",
            "sys-subsystem-net-devices-%i.device".to_owned()
        ))
    );
    // The same rule starting another unit starts no template.
    assert_eq!(
        held_by_a_card(&[
            (&template, unit),
            (
                rule,
                "SUBSYSTEM==\"net\", ENV{SYSTEMD_WANTS}+=\"other@$kernel.service\"\n"
            )
        ]),
        None
    );
}
