// SPDX-License-Identifier: Apache-2.0

//! The rules of the network cards: what brings a card up waits for the
//! firewall, which fails with its ruleset ([`every_card_waits_for_the_firewall`]),
//! and no unit the boot waits for waits for a card's device
//! ([`no_boot_target_waits_for_a_card`]) -- each what [`super::fit_to_ship`]
//! asks of a finished image.

use std::collections::{BTreeMap, BTreeSet};

use atomos_config::schema::firewall::RULESET_UNIT as RULESET;
use atomos_modulekit::rootfs::Rootfs;

use super::Carries;

/// The programs that bring a network card up, each by the name of its
/// file, and what of its command says it does: a link set up by `ip`
/// (ip-link(8)), `ifconfig` (ifconfig(8)) or `networkctl` (networkctl(1));
/// what a manager of links does by itself as it runs -- `systemd-networkd`
/// (systemd.network(5)), `ConnMan` (connman(8)), iwd (iwd(8)), and the DHCP
/// clients, which bring their card up to ask on it (dhclient(8),
/// dhcpcd(8), udhcpc in busybox(1)); ifupdown's `ifup` (ifup(8)) and its
/// hot-plug helper, which starts `ifup@<card>.service` for every card that
/// appears; `wpa_supplicant` given a card (`-i`, `wpa_supplicant(8)`),
/// `hostapd` (hostapd(8)), `pppd` (pppd(8)) and `wg-quick` (wg-quick(8)).
fn brings_a_card_up(words: &[String]) -> bool {
    fn named(word: &str) -> &str {
        crate::units::reader::file_name(word)
    }
    let mut words = unwrapped(words);
    // One of [`RUNNERS`]: the script one of [`SCRIPTS`] hands a shell, and
    // the command that begins at the first word after it that names a
    // program read here.
    while words
        .first()
        .is_some_and(|program| RUNNERS.contains(&named(program)))
    {
        let begins = words.iter().skip(1).position(|word| {
            let program = named(word);
            ["ip", "ifconfig", "networkctl", "wg-quick", "wpa_supplicant"].contains(&program)
                || MANAGERS.contains(&program)
                || SHELLS.contains(&program)
                || RUNNERS.contains(&program)
                || WRAPPERS.iter().any(|(name, _)| *name == program)
        });
        let own = words
            .get(..begins.map_or(words.len(), |at| at + 1))
            .unwrap_or_default();
        if own.windows(2).any(|pair| {
            matches!(pair, [flag, script] if SCRIPTS.contains(&flag.as_str())
                && crate::units::started::simple_commands(script).iter().any(|command| brings_a_card_up(command)))
        }) {
            return true;
        }
        let Some(at) = begins else {
            return false;
        };
        words = unwrapped(words.get(at + 1..).unwrap_or_default());
    }
    judged(words)
}

/// The programs that bring a card up whatever they are told: the managers
/// of links and their helpers -- NetworkManager, and atomos's own network
/// manager, which brings its cards up over netlink (decision 0121) -- the
/// DHCP clients, a hotspot's hostapd, and pppd ([`brings_a_card_up`]).
const MANAGERS: [&str; 12] = [
    "NetworkManager",
    "atomos-network-manager",
    "systemd-networkd",
    "connmand",
    "iwd",
    "dhclient",
    "dhcpcd",
    "udhcpc",
    "ifup",
    "ifupdown-hotplug",
    "hostapd",
    "pppd",
];

/// Whether the command `words`, its program first, brings a card up by
/// its program and what it says ([`brings_a_card_up`]).
fn judged(words: &[String]) -> bool {
    let Some((program, arguments)) = words.split_first() else {
        return false;
    };
    let said = |word: &str| arguments.iter().any(|argument| argument == word);
    let operands: Vec<&String> = arguments
        .iter()
        .filter(|argument| !argument.starts_with('-'))
        .collect();
    match crate::units::reader::file_name(program) {
        // A shell's script, `sh -c '...'`: each of its simple commands.
        shell if SHELLS.contains(&shell) => arguments
            .iter()
            .position(|argument| {
                (argument.starts_with('-') && !argument.starts_with("--") && argument.contains('c'))
                    || argument == "--command"
            })
            .and_then(|at| arguments.get(at + 1))
            .is_some_and(|script| {
                crate::units::started::simple_commands(script)
                    .iter()
                    .any(|command| brings_a_card_up(command))
            }),
        "ip" => ip_sets_a_link_up(arguments),
        // ifconfig(8): a card named with anything to set brings it up,
        // but `down`; the loopback is no card.
        "ifconfig" => {
            operands.first().is_none_or(|card| *card != "lo")
                && (said("up") || (operands.len() >= 2 && !said("down")))
        }
        "networkctl" => operands.first().is_some_and(|verb| *verb == "up"),
        "wg-quick" => operands.first().is_some_and(|verb| *verb == "up"),
        // wpa_supplicant(8): `-i` among its options, alone or after others
        // in one word (`-Bi`), up to one that takes a value.
        "wpa_supplicant" => arguments.iter().any(|argument| {
            argument
                .strip_prefix('-')
                .filter(|options| !options.starts_with('-'))
                .is_some_and(|options| {
                    options
                        .chars()
                        .take_while(|option| !VALUED_OPTIONS.contains(*option))
                        .chain(
                            options
                                .chars()
                                .find(|option| VALUED_OPTIONS.contains(*option)),
                        )
                        .any(|option| option == 'i')
                })
        }),
        other => MANAGERS.contains(&other),
    }
}

/// The options of `wpa_supplicant` that take a value (its `getopt` string,
/// `b:Bc:C:D:de:f:g:G:hi:I:KLMm:No:O:p:P:qsTtuvW`): in one word of options,
/// what comes after the first of them is its value.
const VALUED_OPTIONS: &str = "bcCDefgGiImoOpP";

/// The shells whose `-c` runs a script of simple commands (sh(1) and its
/// kin, fish(1) -- the atomos Shell).
const SHELLS: [&str; 8] = ["sh", "bash", "dash", "ash", "ksh", "mksh", "zsh", "fish"];

/// The programs that run the command after them -- their own options and
/// arguments first -- each with the options of its that take a value in
/// the next word: `exec` and the shell's reserved words, nohup(1),
/// nice(1), setsid(1), stdbuf(1), timeout(1), chrt(1), ionice(1), and
/// busybox(1), its applet the first argument.
const WRAPPERS: [(&str, &[&str]); 18] = [
    ("exec", &["-a"]),
    ("{", &[]),
    ("if", &[]),
    ("then", &[]),
    ("else", &[]),
    ("elif", &[]),
    ("do", &[]),
    ("while", &[]),
    ("until", &[]),
    ("!", &[]),
    ("nohup", &[]),
    ("nice", &["-n", "--adjustment"]),
    ("setsid", &[]),
    ("stdbuf", &["-i", "-o", "-e"]),
    ("timeout", &["-s", "-k", "--signal", "--kill-after"]),
    ("chrt", &[]),
    ("ionice", &["-c", "-n", "-p", "--class", "--classdata"]),
    ("busybox", &[]),
];

/// The programs that run a command after their own words, whose options
/// are too many to tell from the command's, read as starting one at the
/// first word after their name that names a program read here, or in the
/// script one of their options hands a shell (`su -c`, `env -S`):
/// env(1), systemd-run(1), systemd-cat(1), taskset(1), runuser(1), su(1),
/// sudo(8), doas(1), xargs(1), flock(1), nsenter(1), chroot(8),
/// setpriv(1) and start-stop-daemon(8).
const RUNNERS: [&str; 14] = [
    "env",
    "systemd-run",
    "systemd-cat",
    "taskset",
    "runuser",
    "su",
    "sudo",
    "doas",
    "xargs",
    "flock",
    "nsenter",
    "chroot",
    "setpriv",
    "start-stop-daemon",
];

/// The options of [`RUNNERS`] that hand the next word to a shell, or split
/// it into a command as one does: `su -c`, `runuser -c`, `env -S`.
const SCRIPTS: [&str; 4] = ["-c", "--command", "-S", "--split-string"];

/// The command `words` runs once what only runs the rest is taken off:
/// assignments to variables (`NAME=value`), and each of [`WRAPPERS`] with
/// its own options and, for `timeout` and `chrt`, the number before the
/// command.
fn unwrapped(words: &[String]) -> &[String] {
    let mut rest = words;
    loop {
        let Some((first, after)) = rest.split_first() else {
            return rest;
        };
        let program = crate::units::reader::file_name(first);
        if first.contains('=') && !first.starts_with('=') && !first.starts_with('-') {
            rest = after;
            continue;
        }
        let Some((_, valued)) = WRAPPERS.iter().find(|(name, _)| *name == program) else {
            return rest;
        };
        let mut words = after;
        while let Some((word, more)) = words.split_first() {
            if valued.contains(&word.as_str()) {
                words = more.get(1..).unwrap_or_default();
            } else if word.starts_with('-') || word.contains('=') {
                words = more;
            } else if matches!(program, "timeout" | "chrt")
                && word.starts_with(|character: char| character.is_ascii_digit())
            {
                words = more;
                break;
            } else {
                break;
            }
        }
        rest = words;
    }
}

/// ip-link(8): `ip [options] link add|set|change|replace ... up`. The
/// options as ip.c reads them, with one dash or two, by any beginning of
/// each as short as its order lets it be -- `-f` is `-family`, `-r`
/// `-resolve` and `-rc` `-rcvbuf` -- those that take a value skipped with
/// it; one of another network namespace's (`-netns`) is not the machine's,
/// and a batch (`-batch`) cannot be judged by its command, so it is read
/// as setting a link up. The object and the command as short as `ip` takes
/// them, as iplink.c reads them -- `s` is `set` -- and `show` lists,
/// whatever it names; the loopback (`lo`) is no card.
fn ip_sets_a_link_up(arguments: &[String]) -> bool {
    /// Each option that matters here, and the shortest beginning of it ip
    /// reads as it.
    const OPTIONS: [(&str, usize); 5] = [
        ("-loops", 2),
        ("-family", 2),
        ("-batch", 2),
        ("-netns", 2),
        ("-rcvbuf", 3),
    ];
    let mut operands = Vec::new();
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        let Some(rest) = word.strip_prefix('-') else {
            operands.push(word.as_str());
            continue;
        };
        let option = format!("-{}", rest.strip_prefix('-').unwrap_or(rest));
        match OPTIONS
            .iter()
            .find(|(whole, shortest)| option.len() >= *shortest && whole.starts_with(&option))
        {
            Some(("-batch", _)) => return true,
            Some(("-netns", _)) => return false,
            Some(_) => {
                words.next();
            }
            None => {}
        }
    }
    let object = operands.first();
    let writes = operands.get(1).is_some_and(|command| {
        ["add", "set", "change", "replace"]
            .iter()
            .any(|whole| whole.starts_with(command))
    });
    // The loopback is no card.
    object.is_some_and(|object| "link".starts_with(object))
        && writes
        && operands.contains(&"up")
        && !operands.contains(&"lo")
}

/// The fourteenth rule, alone: every network card waits for the firewall's
/// ruleset -- whatever brings one up is a unit that requires the
/// firewall's unit and starts after it.
///
/// The services that listen on a card -- the clock's, SSH, the resolver,
/// each network's DHCP server -- are ordered after no firewall: they are
/// safe because a card stays down until something brings it up, and what
/// does -- NetworkManager, a hotspot's hostapd -- requires [`RULESET`]
/// and starts after it, so that a ruleset that fails to load leaves every
/// card down (measurement 0043). So every service or socket the image
/// starts (the engine's `units::started`) that runs a command that brings
/// a card up (`brings_a_card_up`) -- started by a link, a dependency, a
/// socket, timer or path unit, a bus, `systemctl`, or udev's
/// `SYSTEMD_WANTS` -- says both, as systemd reads it with every drop-in
/// over it; the firewall's unit fails where its ruleset does
/// (`fails_with_its_ruleset`); and no file of a bus's system services and
/// no udev rule runs such a command itself, outside any unit, where
/// nothing could order it after the firewall's (the engine's `udev`).
///
/// # Errors
///
/// [`Carries::Unguarded`] for a unit that brings a card up without waiting
/// for the firewall, in the order of the units' names;
/// [`Carries::FirewallMaySucceed`] for a firewall's unit that holds them
/// back from nothing; or [`Carries::BringsACardUp`] naming the first file
/// of a bus's or of udev's that brings one up.
pub fn every_card_waits_for_the_firewall(image: &Rootfs) -> Result<(), Carries> {
    let rules = crate::udev::rules(image);
    let mut raises_a_card = false;
    for runs in started_by_the_image(image, &rules) {
        if let Some(command) = runs
            .commands
            .iter()
            .find(|command| brings_a_card_up(&command.words))
        {
            waits_for_the_firewall(&runs.file, command)?;
            raises_a_card = true;
        }
    }
    if raises_a_card
        && let Some(firewall) = crate::units::loaded(image, "service", "Service")
            .into_iter()
            .find(|unit| crate::units::reader::file_name(&unit.path) == RULESET)
    {
        fails_with_its_ruleset(&firewall)?;
    }
    let by_buses = crate::units::started::bus_services(image)
        .into_iter()
        .flat_map(|(path, _, runs)| runs.into_iter().map(move |command| (path.clone(), command)));
    let by_rules = rules.into_iter().flat_map(|rule| {
        rule.runs
            .into_iter()
            .map(move |command| (rule.path.clone(), command))
    });
    match by_buses
        .chain(by_rules)
        .find(|(_, command)| brings_a_card_up(&command.words))
    {
        Some((unit, command)) => Err(Carries::BringsACardUp {
            unit,
            command: command.said,
        }),
        None => Ok(()),
    }
}

/// Every service and socket `image` starts (the engine's
/// `units::started`), with the units udev's `rules` start among them --
/// `SYSTEMD_WANTS`, and what their programs ask `systemctl` to start: the
/// one reading of what an image starts, for every rule that judges it.
fn started_by_the_image(
    image: &Rootfs,
    rules: &[crate::udev::Starts],
) -> Vec<crate::units::started::Runs> {
    let wanted: Vec<String> = rules
        .iter()
        .flat_map(|rule| {
            rule.wants
                .iter()
                .map(|unit| crate::units::started::normal(unit))
                .chain(
                    rule.runs
                        .iter()
                        .flat_map(|run| crate::units::started::asks_to_start(&run.words)),
                )
        })
        .collect();
    crate::units::started::started(image, &wanted)
}

/// Whether `unit`, which runs `command` that brings a card up, requires
/// the firewall's unit (or is bound to it) and starts after it, as systemd
/// reads it with every drop-in over it, an empty value taking back no
/// dependency.
///
/// # Errors
///
/// [`Carries::Unguarded`], naming the setting it lacks.
fn waits_for_the_firewall(
    unit: &crate::units::Loaded,
    command: &crate::units::started::Command,
) -> Result<(), Carries> {
    let says = |keys: &[&str]| {
        keys.iter().any(|key| {
            unit.unit
                .dependencies(key)
                .iter()
                .any(|name| name == RULESET)
        })
    };
    let missing = if !says(&["Requires", "BindsTo"]) {
        "Requires"
    } else if !says(&["After"]) {
        "After"
    } else {
        return Ok(());
    };
    Err(Carries::Unguarded {
        unit: unit.path.clone(),
        command: command.said.clone(),
        missing,
    })
}

/// Whether the firewall's unit `firewall` fails where its ruleset does not
/// load, and is done only once it is loaded -- what the `Requires=` and
/// `After=` on it of every unit that brings a card up stand on: a oneshot
/// (`Type=oneshot`, systemd.service(5)), started only when its command has
/// run, a command that runs `nft`; or the firewall's owner
/// (`Type=notify`), started only once it says it is ready, which it says
/// only once its table is taken and loaded and exits 1 where it is not
/// (`atomos_firewall::program::serve`), a command that runs
/// [`OWNER`]; none whose failure is taken for
/// success (a `-` before it) or left to a shell's script (a `|` before
/// it); no exit status of a failure counted a success
/// (`SuccessExitStatus=`); and no condition that skips it rather than
/// failing it (`Condition*=`, `ExecCondition=`).
///
/// # Errors
///
/// [`Carries::FirewallMaySucceed`], naming the setting.
fn fails_with_its_ruleset(firewall: &crate::units::Loaded) -> Result<(), Carries> {
    let refused = |setting: String| {
        Err(Carries::FirewallMaySucceed {
            unit: firewall.path.clone(),
            setting,
        })
    };
    let kind = firewall.service.last("Type").map_or("simple", str::trim);
    let loader = match kind {
        "oneshot" => "nft",
        "notify" => OWNER,
        _ => return refused(format!("Type={kind}")),
    };
    let succeeding = firewall.service.listed("SuccessExitStatus");
    if !succeeding.is_empty() {
        return refused(format!("SuccessExitStatus={}", succeeding.join(" ")));
    }
    // A condition that does not hold skips the unit, which is no failure
    // (systemd.unit(5), "Conditions and Asserts"); an assertion fails it.
    if let Some((key, value)) = firewall.unit.conditions().first() {
        return refused(format!("{key}={value}"));
    }
    // A command's condition, as a list is, taken back by an empty value.
    if let Some(value) = firewall.service.values("ExecCondition").first() {
        return refused(format!("ExecCondition={value}"));
    }
    let values = firewall.service.values("ExecStart");
    let named = atomos_unit_file::specifier::Unit {
        name: Some(RULESET.to_owned()),
        system: true,
    };
    let mut loads = false;
    for value in &values {
        // A line systemd does not read runs nothing, and is no load.
        let Ok(commands) = atomos_unit_file::command::commands(value, &named) else {
            continue;
        };
        for command in commands {
            // `-` takes a failure for success; `|` hands the line to a
            // shell, whose script decides what it exits with (`nft ... ||
            // true`).
            if command.prefixes.contains(['-', '|']) {
                return refused(format!("ExecStart={value}"));
            }
            loads |= command
                .words
                .first()
                .is_some_and(|program| crate::units::reader::file_name(program) == loader);
        }
    }
    if loads {
        Ok(())
    } else {
        refused(format!("ExecStart={}", values.join("; ")))
    }
}

/// The firewall's owner's program (`atomos-firewall`), which its unit
/// runs: ready once its table is loaded.
const OWNER: &str = "atomos-firewall";

/// The targets every later unit of the boot waits for -- `basic.target`
/// and what it is ordered after (bootup(7)) -- and those the networks of
/// every other card wait for (`network-pre.target`, before
/// systemd-networkd; `network.target`, before what serves on them): a
/// unit ordered before one holds them all until it has started.
const THE_BOOT: [&str; 11] = [
    "local-fs-pre.target",
    "local-fs.target",
    "swap.target",
    "cryptsetup.target",
    "sysinit.target",
    "sockets.target",
    "paths.target",
    "slices.target",
    "basic.target",
    "network-pre.target",
    "network.target",
];

/// The prefix and the suffix of the device unit of a network's interface
/// (systemd.device(5): `/sys/subsystem/net/devices/<interface>`).
const A_CARD: (&str, &str) = ("sys-subsystem-net-devices-", ".device");

/// The thirteenth rule, alone: no service or socket `image` starts -- of
/// any writer's, with every drop-in over it, an instance read as its
/// template with its own name filled in -- is ordered before a target the
/// boot or the networks wait for (`basic.target` and the targets before
/// it, `network-pre.target` and `network.target`) and waits for the device
/// of a network's interface, itself or through the started units it is
/// ordered after. What the image starts is read as every other rule of
/// what it starts reads it (`started_by_the_image`): its links, aliases
/// and buses, what those start, and udev's rules. A unit file nothing
/// starts -- a template a package ships for an administrator to enable,
/// as `wpa_supplicant-nl80211@.service` -- holds no boot, and an instance
/// started by hand, which no file says, is not seen; an instance any file
/// starts is refused, one udev names by its device as its template. A
/// unit waits for a device it is ordered after (`After=`), bound to
/// (`BindsTo=`, read as waiting though systemd orders it only with
/// `After=`), or, a socket, listens on (`BindToDevice=`, which systemd
/// orders after its device). `Upholds=` and `Wants=` start another unit
/// and wait for none, so a chain runs through ordering and binding alone,
/// and through units that are started, which alone have a job to wait
/// for. A socket is ordered before `sockets.target` unless
/// `DefaultDependencies=no` (systemd.socket(5)). Where the card is
/// missing, its device's job runs until it times out -- and the boot
/// behind such a unit with it (the booted tests of 2026-12-26: the update
/// receiver's socket held `basic.target` 90 s).
///
/// # Errors
///
/// [`Carries::HoldsTheBoot`], naming the first such unit in the order of
/// their names.
pub fn no_boot_target_waits_for_a_card(image: &Rootfs) -> Result<(), Carries> {
    let a_card = |name: &str| name.starts_with(A_CARD.0) && name.ends_with(A_CARD.1);
    let started = started_by_the_image(image, &crate::udev::rules(image));
    let starts: BTreeSet<&str> = started.iter().map(|runs| runs.name.as_str()).collect();
    // Each unit's later ones, as systemd reads `Before=` and the other
    // side's `After=` and `BindsTo=`, and the card each waits for itself;
    // a word's specifiers filled in as the unit is named.
    let mut later: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut waits: BTreeMap<String, String> = BTreeMap::new();
    for runs in &started {
        let (name, unit) = (&runs.name, &runs.file);
        let named = atomos_unit_file::specifier::Unit {
            name: Some(name.clone()),
            system: true,
        };
        // A word with an instance only the machine names -- a template udev
        // starts for each device -- is kept as written, `%i` and all.
        let resolved = |word: String| {
            atomos_unit_file::specifier::specified(&word, |letter| named.specifier(letter))
                .ok()
                .filter(|said| !said.contains(atomos_unit_file::specifier::UNKNOWN))
                .unwrap_or(word)
        };
        let socket = name.ends_with(".socket");
        let mut before: Vec<String> = unit
            .unit
            .dependencies("Before")
            .into_iter()
            .map(resolved)
            .collect();
        if socket
            && unit
                .unit
                .last("DefaultDependencies")
                .is_none_or(crate::units::yes)
        {
            before.push("sockets.target".to_owned());
        }
        later.entry(name.clone()).or_default().extend(before);
        let mut earlier: Vec<String> = ["After", "BindsTo"]
            .into_iter()
            .flat_map(|key| unit.unit.dependencies(key))
            .map(resolved)
            .collect();
        if socket
            && let Some(interface) = unit.service.last("BindToDevice")
            && !interface.trim().is_empty()
        {
            let interface = resolved(interface.trim().to_owned());
            let escaped = interface.replace('-', "\\x2d");
            earlier.push(format!("{}{escaped}{}", A_CARD.0, A_CARD.1));
        }
        for first in earlier {
            if a_card(&first) {
                waits.entry(name.clone()).or_insert_with(|| first.clone());
            }
            later.entry(first).or_default().insert(name.clone());
        }
    }
    // What waits for a card through the started units it waits for, to a
    // fixed point.
    loop {
        let more: Vec<(String, String)> = waits
            .iter()
            .flat_map(|(name, device)| {
                later
                    .get(name)
                    .into_iter()
                    .flatten()
                    .filter(|next| starts.contains(next.as_str()) && !waits.contains_key(*next))
                    .map(|next| (next.clone(), device.clone()))
            })
            .collect();
        if more.is_empty() {
            break;
        }
        for (next, device) in more {
            waits.entry(next).or_insert(device);
        }
    }
    // The target of the boot a unit is ordered before, through the started
    // units after it.
    let holds = |start: &str| -> Option<&'static str> {
        let mut seen = BTreeSet::new();
        let mut next = vec![start.to_owned()];
        while let Some(name) = next.pop() {
            for after in later.get(&name).into_iter().flatten() {
                if let Some(target) = THE_BOOT.into_iter().find(|target| after == target) {
                    return Some(target);
                }
                if starts.contains(after.as_str()) && seen.insert(after.clone()) {
                    next.push(after.clone());
                }
            }
        }
        None
    };
    for runs in &started {
        if let (Some(device), Some(target)) = (waits.get(&runs.name), holds(&runs.name)) {
            return Err(Carries::HoldsTheBoot {
                unit: runs.name.clone(),
                target,
                device: device.clone(),
            });
        }
    }
    Ok(())
}
