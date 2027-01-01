// SPDX-License-Identifier: Apache-2.0

//! The rule of the cards: what brings a network card up in a finished
//! image, and whether it waits for the firewall -- every unit that brings
//! one up requiring the firewall's unit and starting after it, that unit
//! failing with its ruleset, and nothing outside a unit bringing one up.

use atomos_engine::audit;
use atomos_modulekit::rootfs::{Entry, Rootfs};

use super::{SHIPPED, WRITTEN, laid_links, unit_files};

/// Debian's NetworkManager unit, as the package ships it: ordered after
/// nothing of the firewall's.
const NETWORK_MANAGER: &str = "[Unit]\nDescription=Network Manager\nAfter=network-pre.target \
                               dbus.service\nBefore=network.target\n\n[Service]\nType=dbus\n\
                               ExecStart=/usr/sbin/NetworkManager --no-daemon\n";

/// The firewall module's drop-in over it.
const HELD_BACK: &str = "[Unit]\nRequires=atomos-firewall.service\nAfter=atomos-firewall.service\n";

/// What the rule of the cards says of a tree of `files` and of `links`,
/// each at its path under the tree's root: nothing, or the unit, bus file
/// or rule that brings a card up before the firewall, and what it runs.
fn brought_up(files: &[(&str, &str)], links: &[(&str, &str)]) -> Option<(String, String)> {
    let mut tree = unit_files(files);
    laid_links(&mut tree, links);
    match audit::every_card_waits_for_the_firewall(&tree) {
        Ok(()) => None,
        Err(
            audit::Carries::BringsACardUp { unit, command }
            | audit::Carries::Unguarded { unit, command, .. },
        ) => Some((unit, command)),
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    }
}

/// The firewall module's drop-in over `unit`, at its path: what has it
/// wait for the firewall.
fn held_back(unit: &str) -> String {
    format!("{WRITTEN}/{unit}.d/20-atomos-firewall.conf")
}

/// Verifies: REQ-FIREWALL-17. The network manager brings no card up
/// before the ruleset is loaded, nor where it failed to load. Technique: partition -- by where `Requires=` and `After=` are said
/// (a drop-in, the unit, neither, one of them, the wrong section) and by
/// the setting that requires (`Requires=`, `BindsTo=`). Oracle: systemd's
/// own reading, measurement 0043's two boots.
#[test]
fn the_network_manager_starts_only_after_the_firewall_and_never_without_it() {
    let unit = format!("{SHIPPED}/NetworkManager.service");
    let drop_in = held_back("NetworkManager.service");
    let (link, target) = preset_link("NetworkManager.service");
    let image = |over: Option<&str>| {
        let mut files = vec![(unit.as_str(), NETWORK_MANAGER)];
        files.extend(over.map(|text| (drop_in.as_str(), text)));
        let mut tree = unit_files(&files);
        laid_links(&mut tree, &[(link.as_str(), target.as_str())]);
        tree
    };
    let guarded = |over: Option<&str>| audit::every_card_waits_for_the_firewall(&image(over));
    // As the firewall module writes it, with the stronger binding, and
    // with an empty value after it, which takes back no dependency
    // (systemd.unit(5): "dependencies cannot be reset to an empty list").
    for over in [
        HELD_BACK,
        "[Unit]\nBindsTo=atomos-firewall.service\nAfter=atomos-firewall.service\n",
        "[Unit]\nRequires=atomos-firewall.service\nRequires=\nAfter=atomos-firewall.service\nAfter=\n",
    ] {
        assert!(guarded(Some(over)).is_ok(), "{over}");
    }
    // The breakers: the package's unit alone -- measurement 0043's
    // `before-nowhere` -- one half of the ordering, the other, and both
    // said where systemd reads neither.
    for (over, missing) in [
        (None, "Requires"),
        (Some("[Unit]\nAfter=atomos-firewall.service\n"), "Requires"),
        (Some("[Unit]\nRequires=atomos-firewall.service\n"), "After"),
        (
            Some("[Service]\nRequires=atomos-firewall.service\nAfter=atomos-firewall.service\n"),
            "Requires",
        ),
    ] {
        let Err(audit::Carries::Unguarded {
            unit: named,
            command,
            missing: said,
        }) = guarded(over)
        else {
            panic!("{over:?}: let through");
        };
        assert_eq!(
            (named.as_str(), command.as_str(), said),
            (
                unit.as_str(),
                "ExecStart=/usr/sbin/NetworkManager --no-daemon",
                missing
            ),
            "{over:?}"
        );
    }
    let said = atomos_error::said(&guarded(None).expect_err("refused"));
    assert!(said.contains("Requires=atomos-firewall.service"), "{said}");
    assert!(said.contains("measurement 0043"), "{said}");
    // Present and started by nothing, it brings no card up; an image with
    // no network has nothing to hold back.
    assert!(
        audit::every_card_waits_for_the_firewall(&unit_files(&[(unit.as_str(), NETWORK_MANAGER)]))
            .is_ok()
    );
    assert!(audit::every_card_waits_for_the_firewall(&Rootfs::new()).is_ok());
    // And the whole audit asks it, of an image that has the program.
    let mut whole = image(None);
    whole
        .put("/usr/sbin/NetworkManager", Entry::file("", 0o755))
        .expect("written");
    let audited = audit::fit_to_ship(&whole);
    assert!(
        matches!(audited, Err(audit::Carries::Unguarded { .. })),
        "{:?}",
        audited.as_ref().map_err(|error| atomos_error::said(error))
    );
}

/// Verifies: REQ-FIREWALL-216. Every unit that brings a card up waits for
/// the firewall as the network manager does, whoever wrote it: atomos's
/// own network manager, a hotspot's hostapd (the owner's A-4), a unit of
/// the machine's own -- each refused without the firewall module's
/// drop-in and let through with it. Technique: partition by the program
/// that brings the card up and by the drop-in's presence. Oracle:
/// measurement 0043's two boots; systemd.unit(5) on `Requires=` and
/// `After=`.
#[test]
fn every_unit_that_brings_a_card_up_waits_for_the_firewall() {
    for (name, line) in [
        (
            "atomos-network-manager.service",
            "ExecStart=/usr/libexec/atomos-network-manager",
        ),
        (
            "hostapd.service",
            "ExecStart=/usr/sbin/hostapd -B -P /run/hostapd.pid /etc/hostapd/hostapd.conf",
        ),
        ("raise.service", "ExecStartPre=/usr/sbin/ip link set lan up"),
    ] {
        let unit = format!("{SHIPPED}/{name}");
        let text = format!("[Service]\n{line}\n");
        let (link, target) = preset_link(name);
        let drop_in = held_back(name);
        let alone = [(unit.as_str(), text.as_str())];
        assert_eq!(
            brought_up(&alone, &[(&link, &target)]),
            Some((unit.clone(), line.to_owned())),
            "{name}"
        );
        let guarded = [
            (unit.as_str(), text.as_str()),
            (drop_in.as_str(), HELD_BACK),
        ];
        assert_eq!(brought_up(&guarded, &[(&link, &target)]), None, "{name}");
    }
}

/// A firewall's unit as a oneshot that loads `nft`, as Debian's `nftables`
/// ships one, in the place of atomos's.
const FIREWALL: &str = "[Unit]\nDescription=nftables\nWants=network-pre.target\n\
                        Before=network-pre.target shutdown.target\nConflicts=shutdown.target\n\
                        DefaultDependencies=no\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\n\
                        StandardInput=null\nExecStart=/usr/sbin/nft -f /etc/nftables.conf\n\
                        ExecReload=/usr/sbin/nft -f /etc/nftables.conf\n\
                        ExecStop=/usr/sbin/nft flush ruleset\n";

/// The firewall's owner's unit, as the firewall module writes it in part:
/// ready once its table is loaded.
const OWNER: &str = "[Unit]\nDescription=atomos-firewall\nDefaultDependencies=no\n\n\
                     [Service]\nType=notify\nExecStart=/usr/lib/atomos/atomos-firewall\n";

/// Verifies: REQ-FIREWALL-17. What the network manager waits for fails
/// where the ruleset does not load, and is done only once it is loaded.
/// Technique: a breaker for each way the firewall's unit could succeed
/// without its ruleset -- a type that is done when its program starts,
/// the type left to systemd's default, a `-` before a command, an exit
/// status counted a success, no command or none that runs `nft`, a
/// condition that skips it -- beside each taken back again, a prefix that
/// is not `-`, an assertion, and an image without the network manager.
/// Oracle: systemd.service(5), `Type=` and `ExecStart=`'s prefixes;
/// systemd.unit(5), "Conditions and Asserts".
#[test]
fn the_firewall_s_unit_fails_where_its_ruleset_does_not_load() {
    let manager = format!("{SHIPPED}/NetworkManager.service");
    let held = format!("{WRITTEN}/NetworkManager.service.d/20-atomos-firewall.conf");
    let firewall = format!("{SHIPPED}/atomos-firewall.service");
    let over = format!("{WRITTEN}/atomos-firewall.service.d/50-test.conf");
    let (link, target) = preset_link("NetworkManager.service");
    let judged = |unit: &str, drop_in: &str, with_manager: bool| {
        let files = [
            (firewall.as_str(), unit),
            (over.as_str(), drop_in),
            (manager.as_str(), NETWORK_MANAGER),
            (held.as_str(), HELD_BACK),
        ];
        let mut tree = unit_files(&files);
        if with_manager {
            laid_links(&mut tree, &[(link.as_str(), target.as_str())]);
        }
        audit::every_card_waits_for_the_firewall(&tree)
    };
    for drop_in in [
        "",
        "[Service]\nSuccessExitStatus=1\nSuccessExitStatus=\n",
        "[Service]\nExecStart=\nExecStart=-/usr/sbin/nft -f /x\nExecStart=\n\
         ExecStart=/usr/sbin/nft -f /etc/nftables.conf\n",
        "[Service]\nExecStart=\nExecStart=@/usr/sbin/nft nft -f /etc/nftables.conf\n",
        "[Service]\nExecStartPre=-/usr/sbin/nft list ruleset\n",
        "[Service]\nExecStart=\nExecStart=/usr/sbin/nft -f /a ; /usr/sbin/nft -f /b\n",
        "[Unit]\nConditionPathExists=/x\nConditionVirtualization=\n\
         AssertPathExists=/etc/nftables.conf\n",
    ] {
        assert!(judged(FIREWALL, drop_in, true).is_ok(), "{drop_in}");
    }
    for (unit, drop_in, setting) in [
        (FIREWALL, "[Service]\nType=simple\n", "Type=simple"),
        (FIREWALL, "[Service]\nType= exec\n", "Type=exec"),
        (
            "[Service]\nExecStart=/usr/sbin/nft -f /etc/nftables.conf\n",
            "",
            "Type=simple",
        ),
        (
            FIREWALL,
            "[Service]\nExecStart=\nExecStart=-/usr/sbin/nft -f /etc/nftables.conf\n",
            "ExecStart=-/usr/sbin/nft -f /etc/nftables.conf",
        ),
        (
            FIREWALL,
            "[Service]\nExecStart=:-/usr/sbin/nft -f /x\n",
            "ExecStart=:-/usr/sbin/nft -f /x",
        ),
        (
            FIREWALL,
            "[Service]\nSuccessExitStatus=1 2\n",
            "SuccessExitStatus=1 2",
        ),
        // No command, one that loads nothing, one systemd does not read,
        // and a `-` on the second of a line's commands.
        (FIREWALL, "[Service]\nExecStart=\n", "ExecStart="),
        (
            FIREWALL,
            "[Service]\nExecStart=\nExecStart=/bin/true\n",
            "ExecStart=/bin/true",
        ),
        (
            FIREWALL,
            "[Service]\nExecStart=\nExecStart=/usr/sbin/nft \"unclosed\n",
            "ExecStart=/usr/sbin/nft \"unclosed",
        ),
        (
            FIREWALL,
            "[Service]\nExecStart=\nExecStart=/bin/true ; -/usr/sbin/nft -f /etc/nftables.conf\n",
            "ExecStart=/bin/true ; -/usr/sbin/nft -f /etc/nftables.conf",
        ),
        // Skipped, which is no failure.
        (
            FIREWALL,
            "[Unit]\nConditionPathExists=/nonexistent\n",
            "ConditionPathExists=/nonexistent",
        ),
        (
            FIREWALL,
            "[Service]\nExecCondition=/bin/false\n",
            "ExecCondition=/bin/false",
        ),
    ] {
        let Err(audit::Carries::FirewallMaySucceed {
            unit: named,
            setting: said,
        }) = judged(unit, drop_in, true)
        else {
            panic!("{unit} {drop_in}: let through");
        };
        assert_eq!(
            (named.as_str(), said.as_str()),
            (firewall.as_str(), setting)
        );
        // Without a started unit that brings a card up, none waits for it.
        assert!(judged(unit, drop_in, false).is_ok(), "{drop_in}");
    }
    let said = atomos_error::said(
        &judged(FIREWALL, "[Service]\nType=simple\n", true).expect_err("refused"),
    );
    assert!(said.contains("Type=oneshot"), "{said}");
    assert!(said.contains("measurement 0043"), "{said}");
}

/// Verifies: REQ-FIREWALL-17. The firewall's owner is what the network
/// manager may wait for: a notify service that runs `atomos-firewall`,
/// ready once its table is loaded. Technique: the owner's unit beside a
/// notify service that runs `nft` and the owner's unit of another type.
/// Oracle: systemd.service(5), `Type=notify`; the owner's program, ready
/// once its table is taken and loaded (`atomos_firewall::program`).
#[test]
fn the_firewall_s_owner_is_waited_for_as_it_is_ready_once_loaded() {
    let manager = format!("{SHIPPED}/NetworkManager.service");
    let held = format!("{WRITTEN}/NetworkManager.service.d/20-atomos-firewall.conf");
    let firewall = format!("{SHIPPED}/atomos-firewall.service");
    let over = format!("{WRITTEN}/atomos-firewall.service.d/50-test.conf");
    let (link, target) = preset_link("NetworkManager.service");
    let judged = |drop_in: &str| {
        let files = [
            (firewall.as_str(), OWNER),
            (over.as_str(), drop_in),
            (manager.as_str(), NETWORK_MANAGER),
            (held.as_str(), HELD_BACK),
        ];
        let mut tree = unit_files(&files);
        laid_links(&mut tree, &[(link.as_str(), target.as_str())]);
        audit::every_card_waits_for_the_firewall(&tree)
    };
    assert!(judged("").is_ok());
    for (drop_in, setting) in [
        (
            "[Service]\nExecStart=\nExecStart=/usr/sbin/nft -f /etc/nftables.conf\n",
            "ExecStart=/usr/sbin/nft -f /etc/nftables.conf",
        ),
        ("[Service]\nType=simple\n", "Type=simple"),
        (
            "[Service]\nExecStart=\nExecStart=-/usr/lib/atomos/atomos-firewall\n",
            "ExecStart=-/usr/lib/atomos/atomos-firewall",
        ),
    ] {
        let Err(audit::Carries::FirewallMaySucceed {
            unit: named,
            setting: said,
        }) = judged(drop_in)
        else {
            panic!("{drop_in}: let through");
        };
        assert_eq!(
            (named.as_str(), said.as_str()),
            (firewall.as_str(), setting)
        );
    }
}

/// Verifies: REQ-FIREWALL-17. The firewall's unit leaves its exit to no
/// shell's script, and a command's condition taken back again skips
/// nothing. Technique: a breaker -- a `|` before the command, whose script
/// says `|| true` -- beside the same unit without it, and a condition of a
/// command emptied again, as one of `[Unit]` is. Oracle:
/// systemd.service(5), `ExecStart=`'s prefixes and `ExecCondition=`.
#[test]
fn the_firewall_s_unit_leaves_its_exit_to_no_script_and_an_emptied_condition_is_none() {
    let firewall = format!("{SHIPPED}/atomos-firewall.service");
    let over = format!("{WRITTEN}/atomos-firewall.service.d/50-test.conf");
    let (link, target) = preset_link("raise.service");
    let judged = |drop_in: &str| {
        let mut tree = unit_files(&[
            (firewall.as_str(), FIREWALL),
            (over.as_str(), drop_in),
            (
                &format!("{SHIPPED}/raise.service"),
                &format!("{HELD_BACK}[Service]\nExecStart=/sbin/dhclient lan\n"),
            ),
        ]);
        laid_links(&mut tree, &[(link.as_str(), target.as_str())]);
        audit::every_card_waits_for_the_firewall(&tree)
    };
    let script = "ExecStart=|/usr/sbin/nft -f /etc/nftables.conf || true";
    let Err(audit::Carries::FirewallMaySucceed { unit, setting }) =
        judged(&format!("[Service]\nExecStart=\n{script}\n"))
    else {
        panic!("{script}: let through");
    };
    assert_eq!(
        (unit.as_str(), setting.as_str()),
        (firewall.as_str(), script)
    );
    for drop_in in ["", "[Service]\nExecCondition=/bin/false\nExecCondition=\n"] {
        assert!(judged(drop_in).is_ok(), "{drop_in}");
    }
}

/// systemd's own manager of links, as Debian's `systemd` ships it.
const NETWORKD: &str = "[Unit]\nDescription=Network Configuration\nWants=systemd-networkd.socket \
                        network.target\nBefore=network.target\n\n[Service]\nType=notify-reload\n\
                        ExecStart=!!/usr/lib/systemd/systemd-networkd\n\n[Install]\n\
                        WantedBy=multi-user.target\nAlso=systemd-networkd.socket\n\
                        Alias=dbus-org.freedesktop.network1.service\n";

/// Verifies: REQ-FIREWALL-216. systemd-networkd, which waits for no
/// firewall, brings no card up. Technique: a breaker for
/// each way systemd-networkd comes to be started -- a link of the image's
/// presets, its socket, its bus name, a unit bound to it -- beside the
/// unit present and started by nothing, and masked. Oracle:
/// systemd.unit(5), systemd.socket(5) and the bus's activation as systemd
/// and dbus read them.
#[test]
fn systemd_networkd_started_any_way_is_refused_and_present_alone_is_not() {
    let networkd = format!("{SHIPPED}/systemd-networkd.service");
    let socket = format!("{SHIPPED}/systemd-networkd.socket");
    let wait = format!("{SHIPPED}/systemd-networkd-wait-online.service");
    let files = [
        (networkd.as_str(), NETWORKD),
        (
            socket.as_str(),
            "[Socket]\nListenNetlink=route 1361\nService=systemd-networkd.service\n",
        ),
        (
            wait.as_str(),
            "[Unit]\nBindsTo=systemd-networkd.service\nAfter=systemd-networkd.service\n\
             [Service]\nExecStart=/usr/lib/systemd/systemd-networkd-wait-online\n",
        ),
        (
            "/usr/share/dbus-1/system-services/org.freedesktop.network1.service",
            "[D-BUS Service]\nName=org.freedesktop.network1\nExec=/bin/false\nUser=root\n\
             SystemdService=dbus-org.freedesktop.network1.service\n",
        ),
    ];
    let refused = Some((
        networkd.clone(),
        "ExecStart=!!/usr/lib/systemd/systemd-networkd".to_owned(),
    ));
    // Present, enabled by nothing: its bus name stands for no unit.
    assert_eq!(brought_up(&files, &[]), None);
    for link in [
        (
            "/etc/systemd/system/multi-user.target.wants/systemd-networkd.service",
            networkd.as_str(),
        ),
        (
            "/etc/systemd/system/sockets.target.wants/systemd-networkd.socket",
            socket.as_str(),
        ),
        (
            "/etc/systemd/system/dbus-org.freedesktop.network1.service",
            networkd.as_str(),
        ),
        (
            "/etc/systemd/system/network-online.target.wants/systemd-networkd-wait-online.service",
            wait.as_str(),
        ),
        (
            "/usr/lib/systemd/system/sysinit.target.requires/systemd-networkd.service",
            "../systemd-networkd.service",
        ),
    ] {
        assert_eq!(brought_up(&files, &[link]), refused, "{link:?}");
    }
    // Masked, nothing starts it, whatever names it.
    assert_eq!(
        brought_up(
            &files,
            &[
                (
                    "/etc/systemd/system/multi-user.target.wants/systemd-networkd.service",
                    networkd.as_str(),
                ),
                ("/etc/systemd/system/systemd-networkd.service", "/dev/null"),
            ]
        ),
        None
    );
}

/// ifupdown's units and its rule, as Debian's `ifupdown` 0.8.44 ships them.
const NETWORKING: &str = "[Unit]\nDescription=Raise network interfaces\n[Service]\n\
                          Type=oneshot\nExecStartPre=-/bin/sh -c '[ \"$CONFIGURE_INTERFACES\" != \
                          \"no\" ] && [ -n \"$(ifquery --read-environment --list --exclude=lo)\" ] \
                          && udevadm settle'\nExecStart=/sbin/ifup -a --read-environment\n\
                          RemainAfterExit=true\n";

/// ifupdown's unit of one card, which its rule's helper starts.
const IFUP: &str = "[Unit]\nDescription=ifup for %I\nStopWhenUnneeded=yes\n[Service]\n\
                    ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'\n\
                    ExecStop=/sbin/ifdown %I\nRemainAfterExit=true\n";

/// Verifies: REQ-FIREWALL-216. ifupdown brings no card up beside the
/// network manager. Technique: a breaker for each of its ways -- `networking.service`
/// enabled, the hot-plug rule that runs whatever the presets say, a rule
/// that has udev start `ifup@` for a card, a unit's `systemctl` -- beside
/// the package's units started by nothing. Oracle: ifupdown's own units
/// and rule, read as systemd and udev read them.
#[test]
fn ifupdown_started_by_a_link_its_rule_or_systemctl_is_refused() {
    let networking = format!("{SHIPPED}/networking.service");
    let ifup = format!("{SHIPPED}/ifup@.service");
    let rule = "/usr/lib/udev/rules.d/80-ifupdown.rules";
    let units = [(networking.as_str(), NETWORKING), (ifup.as_str(), IFUP)];
    assert_eq!(brought_up(&units, &[]), None);
    assert_eq!(
        brought_up(
            &units,
            &[(
                "/etc/systemd/system/multi-user.target.wants/networking.service",
                networking.as_str(),
            )]
        ),
        Some((
            networking.clone(),
            "ExecStart=/sbin/ifup -a --read-environment".to_owned()
        ))
    );
    // The package's rule, which runs whatever the presets say.
    let mut with_rule = units.to_vec();
    with_rule.push((
        rule,
        "# comment\nSUBSYSTEM==\"net\", ACTION==\"add|remove\", RUN+=\"ifupdown-hotplug\"\n",
    ));
    assert_eq!(
        brought_up(&with_rule, &[]),
        Some((rule.to_owned(), "RUN+=\"ifupdown-hotplug\"".to_owned()))
    );
    // A rule of the machine's own that has udev start a card's unit, or
    // `systemctl` asked to: its template is read for the instance.
    for line in [
        "SUBSYSTEM==\"net\", TAG+=\"systemd\", ENV{SYSTEMD_WANTS}+=\"ifup@$name.service\"",
        "SUBSYSTEM==\"net\", RUN+=\"/usr/bin/systemctl --no-block start ifup@%k\"",
    ] {
        let mut files = units.to_vec();
        files.push(("/etc/udev/rules.d/70-cards.rules", line));
        assert_eq!(
            brought_up(&files, &[]),
            Some((
                ifup.clone(),
                "ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'".to_owned()
            )),
            "{line}"
        );
    }
    // A unit the image starts that asks `systemctl` to start it; enabling
    // it starts it only `--now`.
    let starter = format!("{WRITTEN}/raise.service");
    for (command, started) in [
        ("/usr/bin/systemctl start networking", true),
        ("/usr/bin/systemctl enable --now networking", true),
        ("/usr/bin/systemctl reenable networking --now", true),
        (
            "/bin/sh -c 'true && systemctl start networking; echo'",
            true,
        ),
        (
            "/usr/bin/env A=1 systemctl --no-block start networking",
            true,
        ),
        // A script read as the judge of commands reads it: separators
        // within quotes part nothing, and a backslash the shell takes off
        // (`s\ystemctl`, which systemd hands it so) is taken off.
        (
            "/bin/sh -c \"echo 'a;b' ; systemctl start networking\"",
            true,
        ),
        ("/bin/sh -c \"s\\\\ystemctl start networking\"", true),
        ("/usr/bin/systemctl enable networking", false),
        (
            "/bin/sh -c 'systemctl status networking; start networking'",
            false,
        ),
    ] {
        let mut files = units.to_vec();
        let text = format!("[Service]\nExecStart={command}\n");
        files.push((starter.as_str(), text.as_str()));
        assert_eq!(
            brought_up(
                &files,
                &[(
                    "/etc/systemd/system/multi-user.target.wants/raise.service",
                    "../raise.service"
                )]
            )
            .map(|(unit, _)| unit),
            started.then(|| networking.clone()),
            "{command}"
        );
    }
    // A rule masked in /etc hides the package's of its name.
    assert_eq!(
        brought_up(
            &with_rule,
            &[("/etc/udev/rules.d/80-ifupdown.rules", "/dev/null")]
        ),
        None
    );
}

/// Verifies: REQ-FIREWALL-216. No unit, bus or rule of any writer's runs a
/// command that sets a card up. Technique: partition over the programs that bring a card up
/// and the forms of each, and over what starts the unit (a link, a
/// dependency, a socket, a timer, a path, a bus's own program, a rule's
/// match); boundaries -- the same programs reading, setting a card down,
/// in a namespace of their own, and the network manager itself. Oracle:
/// each program's manual page, as `brings_a_card_up` cites it.
#[test]
fn a_command_that_brings_a_card_up_is_refused_wherever_the_image_starts_it() {
    let unit = format!("{WRITTEN}/raise.service");
    let wanted = "/etc/systemd/system/multi-user.target.wants/raise.service";
    let started = |line: &str| {
        brought_up(
            &[(unit.as_str(), &format!("[Service]\n{line}\n"))],
            &[(wanted, "../raise.service")],
        )
        .map(|(_, command)| command)
    };
    for line in [
        "ExecStartPre=/usr/sbin/ip link set dev lan up",
        "ExecStart=ip -4 l s lan up",
        "ExecStart=/usr/sbin/ip link add lan0 type dummy up",
        "ExecStart=/usr/sbin/ifconfig lan 192.0.2.1",
        "ExecStart=/usr/sbin/ifconfig lan up",
        "ExecStart=networkctl up lan",
        "ExecStart=/usr/bin/wg-quick up site",
        "ExecStart=/sbin/wpa_supplicant -c /etc/w.conf -ilan",
        "ExecStart=/sbin/dhclient lan",
        "ExecStart=/usr/sbin/dhcpcd -B",
        "ExecStart=/usr/sbin/connmand -n",
        "ExecStart=/usr/libexec/iwd",
        "ExecStart=/usr/sbin/hostapd /etc/h.conf",
        "ExecStart=/usr/sbin/pppd call isp",
        "ExecStart=/bin/busybox udhcpc -i lan",
        "ExecStart=/bin/sh -c 'sleep 1 && ip link set \"lan\" up'",
        "ExecStart=|cd /srv && ip link set lan up",
        "ExecStart=/bin/sh -c \"i\\\\p link set lan up\"",
        "ExecStopPost=/usr/sbin/ip link set lan up",
    ] {
        assert_eq!(started(line).as_deref(), Some(line), "{line}");
    }
    // Said again after an emptied list: the last is what runs.
    assert_eq!(
        started(
            "ExecStart=/usr/sbin/ip link set lan up\nExecStart=\nExecStart=/usr/sbin/ifconfig lan up"
        )
        .as_deref(),
        Some("ExecStart=/usr/sbin/ifconfig lan up")
    );
    // Reading, setting down, another namespace's, a shell's script with
    // nothing of it, and lines systemd does not read as written.
    for line in [
        "ExecStart=/usr/sbin/ip link show up",
        "ExecStart=/usr/sbin/ip -n probe link set wire up",
        "ExecStart=/usr/sbin/ip address add 192.0.2.1/24 dev lan",
        "ExecStart=/usr/sbin/ip link",
        "ExecStart=/usr/sbin/ip",
        "ExecStart=/usr/sbin/ifconfig -a",
        "ExecStart=/usr/sbin/ifconfig lan",
        "ExecStart=/usr/sbin/ifconfig lan down",
        "ExecStart=networkctl status",
        "ExecStart=networkctl",
        "ExecStart=/usr/bin/wg-quick down site",
        "ExecStart=/sbin/wpa_supplicant -u -s -O DIR=/run/wpa_supplicant",
        "ExecStart=/bin/sh -c 'echo up'",
        "ExecStart=/bin/sh -c",
        "ExecStart=/bin/sh /usr/libexec/raise",
        "ExecStart=/bin/bash --norc -e",
        "ExecStart=/bin/busybox",
        "ExecStart=/usr/sbin/ip link set lan up\nExecStart=",
        "ExecStart=/usr/sbin/ip link set \"lan up",
        "ExecStart=/usr/bin/systemctl status networking",
        "ExecStart=/usr/bin/systemctl --quiet",
        "Description=/usr/sbin/ip link set lan up",
    ] {
        assert_eq!(started(line), None, "{line}");
    }
    // Not started at all: written, and linked by nothing.
    assert_eq!(
        brought_up(
            &[(
                unit.as_str(),
                "[Service]\nExecStart=/usr/sbin/ip link set lan up\n"
            )],
            &[]
        ),
        None
    );
    // The network manager itself, which waits for the firewall.
    assert_eq!(
        brought_up(
            &[
                (
                    &format!("{SHIPPED}/NetworkManager.service"),
                    NETWORK_MANAGER
                ),
                (
                    &format!("{WRITTEN}/NetworkManager.service.d/20-atomos-firewall.conf"),
                    HELD_BACK
                ),
                (
                    &format!("{WRITTEN}/NetworkManager.service.d/50-up.conf"),
                    "[Service]\nExecStartPost=/usr/sbin/ip link set lan up\n"
                ),
            ],
            &[(
                "/etc/systemd/system/multi-user.target.wants/NetworkManager.service",
                "/usr/lib/systemd/system/NetworkManager.service"
            )]
        ),
        None
    );
}

/// Verifies: REQ-FIREWALL-216. A command that brings a card up is refused
/// behind what only runs it. Technique: partition over `ip`'s options
/// (those that take a value, a batch, another namespace's), over what
/// runs the command after it -- a shell's reserved words, a variable's
/// assignment, `exec`, env(1) and its kin, a runner whose options are not
/// read, `su -c` -- over `wpa_supplicant`'s options in one word, and the
/// network manager's program run by another unit; boundaries -- a link
/// set down or otherwise, a wrapper with nothing after it. Oracle: each
/// program's manual page, ip.c's and iplink.c's reading of its words.
#[test]
fn a_card_brought_up_behind_options_or_what_runs_it_is_refused() {
    let unit = format!("{WRITTEN}/raise.service");
    let started = |line: &str| {
        brought_up(
            &[(unit.as_str(), &format!("[Service]\n{line}\n"))],
            &[(
                "/etc/systemd/system/multi-user.target.wants/raise.service",
                "../raise.service",
            )],
        )
        .map(|(_, command)| command)
    };
    for line in [
        "ExecStart=/usr/sbin/ip -f inet link set lan up",
        "ExecStart=/usr/sbin/ip --family inet6 -r link set lan up",
        "ExecStart=/usr/sbin/ip -rc 1024 -loops 1 link set lan up",
        "ExecStart=/usr/sbin/ip -batch /etc/links",
        "ExecStart=/bin/sh -c 'if ip link set lan up; then exit 0; fi'",
        "ExecStart=/bin/sh -c 'exec env A=1 nice -n 5 timeout -s KILL 10 ip link set lan up'",
        "ExecStart=/bin/sh -c 'x=`ip link set lan up`'",
        "ExecStart=/bin/sh -c '{ ip link set lan up; }'",
        "ExecStart=/bin/sh -c 'A=1 ! ip link set lan up'",
        "ExecStart=/usr/bin/fish -c 'ip link set lan up'",
        "ExecStart=/usr/bin/env -u X LANG=C /usr/sbin/ip link set lan up",
        "ExecStart=/usr/bin/chrt -f 10 /usr/sbin/ip link set lan up",
        "ExecStart=/usr/bin/ionice -c 2 /usr/bin/stdbuf -oL ip link set lan up",
        "ExecStart=/usr/bin/nohup setsid timeout 5 ip link set lan up",
        "ExecStart=/bin/busybox busybox ip link set lan up",
        "ExecStart=/usr/bin/systemd-run -p User=x --wait /usr/sbin/ip link set lan up",
        "ExecStart=/usr/bin/sudo -u x /usr/bin/doas /usr/sbin/ip link set lan up",
        "ExecStart=/usr/sbin/runuser -u net -- ip link set lan up",
        "ExecStart=/bin/su -c 'ip link set lan up' root",
        "ExecStart=/sbin/wpa_supplicant -Bi lan -c /etc/w.conf",
        "ExecStart=/usr/sbin/NetworkManager --no-daemon",
        "ExecStart=/usr/bin/env -S \"ip link set lan up\"",
        "ExecStart=/usr/bin/flock /run/l ifup -a",
        "ExecStart=/usr/bin/nsenter -t 1 -n ip link set lan up",
        "ExecStart=/sbin/start-stop-daemon --start --exec /sbin/dhclient -- lan",
        "ExecStart=/usr/bin/fish --command 'ip link set lan up'",
        "ExecStart=/usr/bin/systemd-cat -t n /sbin/dhclient lan",
    ] {
        assert_eq!(started(line).as_deref(), Some(line), "{line}");
    }
    for line in [
        "ExecStart=/usr/sbin/ip link set lan down",
        "ExecStart=/usr/sbin/ip link set lan mtu 1400",
        "ExecStart=/usr/sbin/ip -r -f inet link show",
        "ExecStart=/usr/sbin/ip --netns probe link set wire up",
        "ExecStart=/usr/sbin/ip - link",
        "ExecStart=/sbin/wpa_supplicant -c/etc/iface -B",
        "ExecStart=/usr/bin/systemd-run --wait /usr/sbin/ip link show",
        "ExecStart=/usr/bin/env LANG=C",
        "ExecStart=/usr/bin/timeout 5",
        "ExecStart=/usr/bin/nice -n",
        "ExecStart=/bin/su -c 'echo up' root",
        "ExecStart=/usr/bin/sudo -u x",
        "ExecStart=/usr/sbin/ip link set lo up",
        "ExecStart=/usr/sbin/ip link set dev lo up",
        "ExecStart=/usr/sbin/ifconfig lo up",
        "ExecStart=/usr/bin/env -S \"echo up\"",
    ] {
        assert_eq!(started(line), None, "{line}");
    }
}

/// What brings a card up in a tree of `files` beside two units that do,
/// `raise.service` and the template `raise@.service`, with `links`: the
/// file of the unit named, or nothing.
fn raised(files: &[(&str, &str)], links: &[(&str, &str)]) -> Option<String> {
    let raise = format!("{SHIPPED}/raise.service");
    let each = format!("{SHIPPED}/raise@.service");
    let up = "[Service]\nExecStart=/sbin/dhclient lan\n";
    let mut all = vec![(raise.as_str(), up), (each.as_str(), up)];
    all.extend_from_slice(files);
    brought_up(&all, links).map(|(unit, _)| unit)
}

/// The link the image's presets make for `unit` of a package's: in
/// `multi-user.target.wants`, to its file.
fn preset_link(unit: &str) -> (String, String) {
    (
        format!("/etc/systemd/system/multi-user.target.wants/{unit}"),
        format!("/usr/lib/systemd/system/{unit}"),
    )
}

/// Verifies: REQ-FIREWALL-216. What starts a unit is followed the way
/// systemd follows it. Technique: one unit that brings a card up, started
/// by each kind of thing that starts units. Oracle: systemd.unit(5),
/// systemd.socket(5), systemd.timer(5), systemd.path(5).
#[test]
fn every_way_a_unit_is_started_is_followed() {
    let named = Some(format!("{SHIPPED}/raise.service"));
    for (kind, text) in [
        ("first.service", "[Unit]\nWants=raise.service\n"),
        ("first.service", "[Unit]\nRequires=other.service raise\n"),
        ("first.service", "[Unit]\nUpholds=raise.service\n"),
        ("first.service", "[Unit]\nOnFailure=raise.service\n"),
        ("first.service", "[Unit]\nOnSuccess=raise.service\n"),
        ("first.target", "[Unit]\nWants=raise.service\n"),
        (
            "first.socket",
            "[Socket]\nListenStream=1\nService=raise.service\n",
        ),
        ("raise.socket", "[Socket]\nListenStream=1\n"),
        ("first.timer", "[Timer]\nOnBootSec=1\nUnit=raise.service\n"),
        ("raise.timer", "[Timer]\nOnBootSec=1\n"),
        ("raise.path", "[Path]\nPathExists=/run/x\n"),
        (
            "first.path",
            "[Path]\nPathExists=/run/x\nUnit=raise.service\n",
        ),
    ] {
        let path = format!("{SHIPPED}/{kind}");
        let (link, target) = preset_link(kind);
        assert_eq!(
            raised(&[(path.as_str(), text)], &[(&link, &target)]),
            named,
            "{kind}: {text}"
        );
    }
    // A socket that accepts starts its template's instances, and an
    // instance linked is read as its template.
    let each = Some(format!("{SHIPPED}/raise@.service"));
    let path = format!("{SHIPPED}/raise.socket");
    let (link, target) = preset_link("raise.socket");
    assert_eq!(
        raised(
            &[(path.as_str(), "[Socket]\nListenStream=1\nAccept=yes\n")],
            &[(&link, &target)]
        ),
        each
    );
    let (link, _) = preset_link("raise@lan.service");
    assert_eq!(
        raised(&[], &[(&link, "/usr/lib/systemd/system/raise@.service")]),
        each
    );
}

/// Verifies: REQ-FIREWALL-216. A file of a bus's or of udev's that is a
/// link is read where it leads, as the bus and udev read it. Technique:
/// partition over the links -- absolute, beside it with `..` and `.`, a
/// hard link, through two, to `/dev/null`, a loop, to nothing, to a
/// directory -- and over the command a bus runs, quoted as a shell quotes,
/// its key with blanks around the `=`.
/// Oracle: the kernel's reading of a path, udev(7) ("a symlink to
/// /dev/null masks"), the D-Bus specification's `Exec=`.
#[test]
fn a_bus_file_or_a_rule_that_is_a_link_is_read_where_it_leads() {
    let bus = "/usr/share/dbus-1/system-services/org.example.Up.service";
    let elsewhere = "/usr/share/dbus-1/services/org.example.Up.service";
    let text = "[D-BUS Service]\nName=org.example.Up\nExec=/bin/sh -c \"ip link set lan up\"\n";
    let said = "Exec=/bin/sh -c \"ip link set lan up\"";
    let rule = "/etc/udev/rules.d/70-up.rules";
    let kept = "/usr/share/atomos/70-up.rules";
    let line = "SUBSYSTEM==\"net\", RUN+=\"/sbin/dhclient %k\"\n";
    let tree = |links: &[(&str, &str)]| {
        let mut tree = unit_files(&[(elsewhere, text), (kept, line)]);
        for (link, target) in links {
            tree.link(link, target).expect("linked");
        }
        tree
    };
    let found = |tree: &Rootfs| match audit::every_card_waits_for_the_firewall(tree) {
        Ok(()) => None,
        Err(audit::Carries::BringsACardUp { unit, command }) => Some((unit, command)),
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    };
    let up = Some((bus.to_owned(), said.to_owned()));
    for links in [
        vec![(bus, elsewhere)],
        vec![(bus, "../services/./org.example.Up.service")],
        vec![
            (bus, "/usr/share/dbus-1/system-services/second.link"),
            ("/usr/share/dbus-1/system-services/second.link", elsewhere),
        ],
    ] {
        assert_eq!(found(&tree(&links)), up, "{links:?}");
    }
    let mut hard = tree(&[]);
    let mut entry = Entry::file("", 0o644);
    entry.content =
        atomos_modulekit::rootfs::Content::HardLink(elsewhere.trim_start_matches('/').to_owned());
    hard.put(bus, entry).expect("put");
    assert_eq!(found(&hard), up);
    for links in [
        vec![(bus, "/dev/null")],
        vec![(bus, "/usr/share/dbus-1/services/gone.service")],
        vec![(bus, "/usr/share/dbus-1/services")],
        vec![
            (bus, "/usr/share/dbus-1/system-services/loop.link"),
            ("/usr/share/dbus-1/system-services/loop.link", bus),
        ],
    ] {
        // Each a link the bus reads no program from, the link it leads
        // through none either.
        assert_eq!(found(&tree(&links)), None, "{links:?}");
    }
    // A rule linked from udev's directory runs; one linked to /dev/null
    // masks the package's of its name.
    assert_eq!(
        found(&tree(&[(rule, kept)])),
        Some((rule.to_owned(), "RUN+=\"/sbin/dhclient %k\"".to_owned()))
    );
    let mut masked = unit_files(&[("/usr/lib/udev/rules.d/70-up.rules", line)]);
    masked.link(rule, "/dev/null").expect("linked");
    assert_eq!(found(&masked), None);
    // Blanks around a key's `=`, as the bus reads a key.
    let spaced = "/usr/share/dbus-1/system-services/org.example.Spaced.service";
    assert_eq!(
        found(&unit_files(&[(
            spaced,
            "[D-BUS Service]\nName = org.example.Spaced\nExec = /usr/sbin/connmand -n\n"
        )])),
        Some((spaced.to_owned(), "Exec=/usr/sbin/connmand -n".to_owned()))
    );
}

/// Verifies: REQ-FIREWALL-216. The units an image starts are found in
/// finite steps, and a dependency taken back in a drop-in is not.
/// Technique: a template whose command starts an instance named after its
/// own, without end; a dependency said again empty. Oracle:
/// systemd.unit(5) -- specifiers, and "dependencies cannot be reset to an
/// empty list".
#[test]
fn a_template_that_starts_itself_ends_and_a_dependency_stays() {
    let each = format!("{SHIPPED}/x@.service");
    let (link, _) = preset_link("x@a.service");
    assert_eq!(
        brought_up(
            &[(
                each.as_str(),
                "[Service]\nExecStart=/usr/bin/systemctl start x@%i0.service\n"
            )],
            &[(&link, "/usr/lib/systemd/system/x@.service")]
        ),
        None
    );
    // An instance of a socket that accepts, its service's command asking
    // for the socket of its own instance's name.
    let socket = format!("{SHIPPED}/foo@.socket");
    let service = format!("{SHIPPED}/foo@.service");
    let (link, _) = preset_link("foo@x.socket");
    assert_eq!(
        brought_up(
            &[
                (socket.as_str(), "[Socket]\nListenStream=1\nAccept=yes\n"),
                (
                    service.as_str(),
                    "[Service]\nExecStart=/usr/bin/systemctl start foo@%i.socket\n"
                ),
            ],
            &[(&link, "/usr/lib/systemd/system/foo@.socket")]
        ),
        None
    );
    // A template that wants many instances of its own: each asks them
    // once, not each of them again.
    let many = format!("{SHIPPED}/t@.service");
    let wants = (0..2000)
        .map(|at| format!("t@{at}.service"))
        .collect::<Vec<_>>()
        .join(" ");
    let text = format!("[Unit]\nWants={wants}\n[Service]\nExecStart=/sbin/dhclient lan\n");
    let (link, _) = preset_link("t@0.service");
    assert_eq!(
        brought_up(
            &[(many.as_str(), text.as_str())],
            &[(&link, "/usr/lib/systemd/system/t@.service")]
        )
        .map(|(unit, _)| unit),
        Some(many.clone())
    );
    let first = format!("{SHIPPED}/first.service");
    let (link, target) = preset_link("first.service");
    assert_eq!(
        raised(
            &[
                (first.as_str(), "[Unit]\nWants=raise.service\n"),
                (
                    &format!("{WRITTEN}/first.service.d/50-none.conf"),
                    "[Unit]\nWants=\n"
                ),
            ],
            &[(&link, &target)]
        ),
        Some(format!("{SHIPPED}/raise.service"))
    );
}

/// Verifies: REQ-FIREWALL-216. A bus and an alias start what they name,
/// and ordering, a requisite and a link outside a starting directory
/// start nothing. Technique: partition, with the boundaries of an alias
/// -- through two, a loop, a mask, one that leads nowhere. Oracle:
/// systemd.unit(5) ("Alias=", "Requisite="), the D-Bus specification's
/// activation.
#[test]
fn a_bus_and_an_alias_start_what_they_name_and_nothing_else_does() {
    let named = Some(format!("{SHIPPED}/raise.service"));
    // A bus's file that names a service, and one that runs its own
    // program; one that names neither runs nothing.
    let bus = "/usr/share/dbus-1/system-services/";
    assert_eq!(
        raised(
            &[(
                &format!("{bus}org.example.Raise.service"),
                "[D-BUS Service]\nName=org.example.Raise\nSystemdService=raise.service\n"
            )],
            &[]
        ),
        named
    );
    assert_eq!(
        brought_up(
            &[(
                &format!("{bus}org.example.Own.service"),
                "[D-BUS Service]\nName=org.example.Own\nExec=/usr/sbin/connmand -n\n"
            )],
            &[]
        ),
        Some((
            format!("{bus}org.example.Own.service"),
            "Exec=/usr/sbin/connmand -n".to_owned()
        ))
    );
    assert_eq!(
        raised(
            &[(
                &format!("{bus}org.example.None.service"),
                "[D-BUS Service]\nName=org.example.None\n"
            )],
            &[]
        ),
        None
    );
    // An alias through aliases; one whose chain never ends, one masked,
    // one that leads to no unit.
    assert_eq!(
        raised(
            &[],
            &[
                (
                    "/etc/systemd/system/first.service",
                    "/etc/systemd/system/second.service"
                ),
                (
                    "/etc/systemd/system/second.service",
                    "/usr/lib/systemd/system/raise.service"
                ),
            ]
        ),
        named
    );
    assert_eq!(
        raised(
            &[],
            &[
                ("/etc/systemd/system/one.service", "two.service"),
                ("/etc/systemd/system/two.service", "one.service"),
                ("/etc/systemd/system/none.service", "/dev/null"),
                (
                    "/etc/systemd/system/gone.service",
                    "/usr/lib/systemd/system/gone.service"
                ),
            ]
        ),
        None
    );
    // Ordering and a requisite start nothing; nor does a link outside a
    // starting directory.
    let path = format!("{SHIPPED}/first.service");
    let (link, target) = preset_link("first.service");
    assert_eq!(
        raised(
            &[(
                path.as_str(),
                "[Unit]\nAfter=raise.service\nBefore=raise.service\nRequisite=raise.service\n\
                 PartOf=raise.service\n"
            )],
            &[(&link, &target)]
        ),
        None
    );
    assert_eq!(
        raised(
            &[],
            &[
                (
                    "/etc/systemd/system/multi-user.target.d/raise.service",
                    "/usr/lib/systemd/system/raise.service"
                ),
                (
                    "/etc/systemd/system/multi-user.target.wants/deeper/raise.service",
                    "/usr/lib/systemd/system/raise.service"
                ),
            ]
        ),
        None
    );
}

/// Verifies: REQ-FIREWALL-216. A bus's file is read wherever the bus reads
/// one, and its `Exec=` as the bus splits it. Technique: partition over the
/// bus's standard directories of system services, and over a backslash and
/// a shell's script in `Exec=`. Oracle: dbus-daemon(1),
/// `<standard_system_servicedirs/>`; dbus's `_dbus_shell_parse_argv`.
#[test]
fn a_bus_file_is_read_in_every_directory_of_the_bus_and_split_as_the_bus_splits_it() {
    let bus = "/usr/share/dbus-1/system-services/";
    // Every one of the bus's standard directories of system services, and
    // a backslash the bus's own reading of `Exec=` takes away, as a shell's
    // does.
    for (directory, exec) in [
        (
            "/usr/local/share/dbus-1/system-services/",
            "/usr/sbin/connmand -n",
        ),
        ("/lib/dbus-1/system-services/", "/usr/sbin/connmand -n"),
        (bus, "/usr/sbin/i\\p link set eth0 up"),
        (bus, "/bin/sh -c 'ip link set eth0 up; true'"),
    ] {
        let file = format!("{directory}org.example.Own.service");
        assert_eq!(
            brought_up(
                &[(
                    &file,
                    &format!("[D-BUS Service]\nName=org.example.Own\nExec={exec}\n")
                )],
                &[]
            ),
            Some((file.clone(), format!("Exec={exec}"))),
            "{file} {exec}"
        );
    }
}

/// Verifies: REQ-FIREWALL-216. A udev rule runs nothing that brings a card
/// up, however it runs it. Technique: partition over the keys that run a program
/// (`RUN`, `RUN{program}`, `PROGRAM`, `IMPORT{program}`) and those that
/// run none (`RUN{builtin}`, a match on `RUN`, a removal), over udev's
/// directories and their order. Oracle: udev(7).
#[test]
fn a_udev_rule_that_brings_a_card_up_is_refused() {
    let ruled = |path: &str, line: &str| {
        brought_up(&[(path, &format!("{line}\n"))], &[]).map(|(_, command)| command)
    };
    let own = "/etc/udev/rules.d/70-cards.rules";
    for (line, command) in [
        (
            "SUBSYSTEM==\"net\", RUN+=\"/usr/sbin/ip link set %k up\"",
            "RUN+=\"/usr/sbin/ip link set %k up\"",
        ),
        (
            "SUBSYSTEM==\"net\", RUN{program}=\"/usr/sbin/ip link set $name up\"",
            "RUN{program}=\"/usr/sbin/ip link set $name up\"",
        ),
        (
            "SUBSYSTEM==\"net\", PROGRAM==\"/sbin/dhclient %k\"",
            "PROGRAM==\"/sbin/dhclient %k\"",
        ),
        (
            "SUBSYSTEM==\"net\", IMPORT{program}=\"/sbin/dhclient %k\"",
            "IMPORT{program}=\"/sbin/dhclient %k\"",
        ),
        (
            "SUBSYSTEM==\"net\", RUN:=\"/usr/sbin/ifconfig %k up\"",
            "RUN:=\"/usr/sbin/ifconfig %k up\"",
        ),
    ] {
        assert_eq!(ruled(own, line).as_deref(), Some(command), "{line}");
        for directory in [
            "/usr/lib/udev/rules.d",
            "/usr/local/lib/udev/rules.d",
            "/lib/udev/rules.d",
        ] {
            assert_eq!(
                ruled(&format!("{directory}/70-cards.rules"), line).as_deref(),
                Some(command),
                "{directory}: {line}"
            );
        }
    }
    for line in [
        "SUBSYSTEM==\"net\", RUN{builtin}+=\"ip link set %k up\"",
        "SUBSYSTEM==\"net\", RUN==\"/usr/sbin/ip link set %k up\"",
        "SUBSYSTEM==\"net\", RUN-=\"/usr/sbin/ip link set %k up\"",
        "SUBSYSTEM==\"net\", RUN+=\"/usr/sbin/ip link show\"",
        "# RUN+=\"/usr/sbin/ip link set %k up\"",
        "SUBSYSTEM==\"net\" RUN+=\"/usr/sbin/ip link set %k up",
        "SUBSYSTEM==\"net\", RUN+=\"\"",
    ] {
        assert_eq!(ruled(own, line), None, "{line}");
    }
    // Not a file of rules: another name, a directory's below.
    assert_eq!(
        ruled(
            "/etc/udev/rules.d/70-cards.rules.off",
            "RUN+=\"/sbin/dhclient %k\""
        ),
        None
    );
    assert_eq!(
        ruled(
            "/etc/udev/rules.d/old/70-cards.rules",
            "RUN+=\"/sbin/dhclient %k\""
        ),
        None
    );
    // A file in /etc hides the package's of its name.
    assert_eq!(
        brought_up(
            &[
                (
                    "/usr/lib/udev/rules.d/70-cards.rules",
                    "RUN+=\"/sbin/dhclient %k\"\n"
                ),
                ("/etc/udev/rules.d/70-cards.rules", "# taken over\n"),
            ],
            &[]
        ),
        None
    );
    // Through the whole audit, the refusal names the firewall's unit.
    let image = unit_files(&[(own, "SUBSYSTEM==\"net\", RUN+=\"/sbin/dhclient %k\"\n")]);
    let said = atomos_error::said(&audit::fit_to_ship(&image).expect_err("refused"));
    assert!(said.contains("atomos-firewall.service"), "{said}");
    assert!(said.contains(own), "{said}");
}
