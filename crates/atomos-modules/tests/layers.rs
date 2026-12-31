// SPDX-License-Identifier: Apache-2.0

//! The layers (decision 0152): every unit a module writes is placed in the
//! slice of the layer the decision assigns it, the operator's services above
//! the base; the
//! numbers `atomos-layers-generator` lays over the slices are the ones the
//! claims work out; and systemd reads the slices and the bounds laid over them as they
//! are meant.

mod common;

use std::fmt::Write as _;

use atomos_config::layers::Layer;

use common::units::values_of;
use common::{built, goldens};

/// Every file a golden case's text holds under `/etc/systemd/system` for a
/// service, whole or a drop-in, each by the unit's name, whether it is the
/// unit whole or a drop-in that places it -- a package's daemon confined, or
/// one only placed -- and its text.
fn service_files(text: &str) -> Vec<(String, bool, String)> {
    let mut out = Vec::new();
    for entry in text.split("== /etc/systemd/system/").skip(1) {
        let (head, body) = entry.split_once('\n').unwrap_or((entry, ""));
        let path = head.split("  ").next().unwrap_or_default();
        let unit = path.split_once(".d/").map_or(path, |(unit, _)| unit);
        let file = !head.contains("  link");
        let whole_unit = path.ends_with(".service") && !path.contains('/');
        let placing = path.ends_with("/90-atomos-hardening.conf")
            || path.ends_with(&format!("/{}.conf", atomos_modules::systemd::PLACED));
        if file && unit.ends_with(".service") {
            out.push((unit.to_owned(), whole_unit || placing, body.to_owned()));
        }
    }
    out
}

/// The units and drop-ins a golden case's text holds that say a service's
/// slice -- a unit of atomos's, a package's daemon confined, or one only
/// placed -- each by the unit's name, and its text.
fn services(text: &str) -> Vec<(String, String)> {
    service_files(text)
        .into_iter()
        .filter(|(_, placing, _)| *placing)
        .map(|(unit, _, body)| (unit, body))
        .collect()
}

/// The layer decision 0152 assigns each service atomos writes or confines,
/// by its whole name or how a family's names begin -- the oracle the units
/// are held to, written from the decision's §2 and its table of layers, not
/// from the code that places them. A service in no row is in the workload.
const ASSIGNED: &[(&str, bool, Layer)] = &[
    // The clock before any network: the one process that sets it, as the
    // time service asks within the image's bounds.
    ("atomos-time-steer.service", true, Layer::Clock),
    // The one loader of every enforced AppArmor profile, which every
    // layer's enforced service starts after: weighed to the kernel's
    // killer as the lowest layer of the base by the decision's amendments
    // of 2026-12-30 and 2026-12-31 (block oneprofileloader), its slice
    // systemd's own, as a shutdown waits for it ([`awaited`]).
    ("atomos-apparmor-profiles.service", true, Layer::Clock),
    // Storage: the pools, their room and keys, the barrier before them, the
    // ARC's share of memory, what looks after them, and a restore carried
    // out before the datasets mount.
    ("atomos-pool-", false, Layer::Storage),
    ("atomos-early-key.service", true, Layer::Storage),
    ("atomos-early-unlock.service", true, Layer::Storage),
    // The barrier before the pools, which ends the moment the vault's seal
    // opens in before any pool is read (roadmap M4.60).
    ("atomos-pcrphase-pools.service", true, Layer::Storage),
    // The journal's return to the pool once its mount is back, which the
    // mount wants (ESC-57, Q-748).
    ("atomos-journal-back.service", true, Layer::Storage),
    ("atomos-scrub-", false, Layer::Storage),
    // The pools' act that answers k3s what its pool records of etcd's data
    // (D-20261225-0413-3), started for the connections waiting.
    ("atomos-cluster-founding.service", true, Layer::Storage),
    ("atomos-trim-", false, Layer::Storage),
    ("atomos-device-errors-", false, Layer::Storage),
    ("atomos-restore-", false, Layer::Storage),
    ("zfs-zed.service", true, Layer::Storage),
    ("atomos-zfs-arc.service", true, Layer::Storage),
    ("atomos-zfs-hostid.service", true, Layer::Storage),
    // The network: the firewall, the size of its connection table and its
    // sets, links, the ingress program, DHCP, the resolver, the reflection
    // of multicast DNS and SSDP between the networks a router provides, and
    // the clock taken from the network.
    ("nftables.service", true, Layer::Network),
    ("atomos-connection-table.service", true, Layer::Network),
    ("atomos-feeds-sets.service", true, Layer::Network),
    ("atomos-feeds-load.service", true, Layer::Network),
    ("NetworkManager.service", true, Layer::Network),
    ("NetworkManager-wait-online.service", true, Layer::Network),
    ("wpa_supplicant.service", true, Layer::Network),
    ("atomos-ingress", false, Layer::Network),
    ("atomos-kea@", false, Layer::Network),
    ("atomos-lease-names.service", true, Layer::Network),
    ("unbound.service", true, Layer::Network),
    ("atomos-resolver-tls.service", true, Layer::Network),
    ("atomos-reflect@", false, Layer::Network),
    ("atomos-time.service", true, Layer::Network),
    ("atomos-time-wait.service", true, Layer::Network),
    ("atomos-time-synchronised.service", true, Layer::Network),
    ("atomos-time-serve.service", true, Layer::Network),
    // Trust: the keyring, which opens the vault (the TPM's way in its own
    // unit since decision 0258 as amended 2026-12-23), the vault's gate
    // (Q-499), the device vault's two units, which tell the keyring what its
    // pool's record says of it and gate what takes from it
    // (D-20261225-0413-3), the serial line's password agent and the
    // machine's SSH host key; and the unit that says the keyring's end
    // (decision 0152 §7 as amended 2026-12-31).
    ("atomos-keyring.service", true, Layer::Trust),
    ("atomos-keyring-ended.service", true, Layer::Trust),
    ("atomos-vault-opened.service", true, Layer::Trust),
    ("atomos-device-vault-record.service", true, Layer::Trust),
    ("atomos-device-vault-kept.service", true, Layer::Trust),
    ("atomos-ask-password-serial.service", true, Layer::Trust),
    ("atomos-ssh-host-key", false, Layer::Trust),
    // The agent: logins, the journal's retention and shipping, the
    // security events' shipping, the machine's health -- the grant of
    // realtime scheduling among it, whose canary guards the processors
    // against realtime threads --, its status (decision 0302), its updates,
    // its backups, its domain, the feeds it fetches, atomos Setup's install
    // program and the restart after it (roadmap M8.29), and the watch of a
    // cluster member's pods' tasks, which says a pod at its bound while the
    // workload holds every task (decision 0152 §4 as amended 2026-12-28).
    ("ssh.service", true, Layer::Agent),
    ("atomos-desktop-console.service", true, Layer::Agent),
    ("atomos-kiosk-console.service", true, Layer::Agent),
    ("atomos-greeter-session-console.service", true, Layer::Agent),
    ("sshd-keygen.service", true, Layer::Agent),
    ("atomos-time-retain-journal.service", true, Layer::Agent),
    ("atomos-node-journal.service", true, Layer::Agent),
    ("atomos-node-security.service", true, Layer::Agent),
    ("atomos-node-status.service", true, Layer::Agent),
    ("atomos-node-health.service", true, Layer::Agent),
    ("atomos-realtime.service", true, Layer::Agent),
    ("smartmontools.service", true, Layer::Agent),
    ("atomos-power.service", true, Layer::Agent),
    ("atomos-update", false, Layer::Agent),
    ("atomos-backup-", false, Layer::Agent),
    ("atomos-dyndns.service", true, Layer::Agent),
    ("atomos-feeds.service", true, Layer::Agent),
    ("atomos-setup", false, Layer::Agent),
    ("atomos-pod-tasks.service", true, Layer::Agent),
    // And what holds the way to sleep and back in memory (decision 0400),
    // which looks after the machine's sleep, the base's and no workload's;
    // its enforced profile is the one loader's (roadmap M4.9).
    ("atomos-resident.service", true, Layer::Agent),
];

/// A kiosk's program, which runs in its account's slice, not in a
/// person's session slice.
const KIOSK_PROGRAM: &str = "atomos-kiosk-program.service";

/// The login screen, which runs in its account's session slice, where its
/// compositor and the login daemon know it by its unit (Q-652, answered
/// 2026-12-25): the greeter's session, no person's.
const GREETER: &str = "atomos-greeter.service";

/// Whether `unit` is one of the units of a person's session that run in
/// their account's slice, `user-<uid>.slice`, below no layer: the owner's
/// decision that a person's session's programs run there (2026-12-23,
/// 07:20 and 08:22; decision 0209), which decision 0152's table does not
/// place: her session manager, the four parts of her desktop shell, named
/// for the program and the part, her clipboard history, and her instance
/// of each of the sound stack's services, `<name>@<uid>.service` (decision
/// 0220, D-20261223-0822), each a unit of the system run as her; and a
/// kiosk's program, which its seat session runs as the kiosk's account,
/// counted and bounded as a person's programs are (D-20261223-0720-3).
fn personal(unit: &str) -> bool {
    [
        "atomos-clipboard-history.service",
        "atomos-session-manager.service",
        KIOSK_PROGRAM,
    ]
    .contains(&unit)
        || atomos_programs::SHELL_PARTS
            .iter()
            .any(|part| unit == format!("{}-{part}.service", atomos_programs::SHELL.name))
        || atomos_config::media::SOUND_UNITS.iter().any(|service| {
            unit.strip_suffix(".service")
                .and_then(|name| name.rsplit_once('@'))
                .is_some_and(|(stem, uid)| {
                    uid.parse::<u32>()
                        .is_ok_and(|uid| service.instance_stem(uid) == format!("{stem}@{uid}"))
                })
        })
}

/// The user ID of the person whose runtime directory `body`, a unit's
/// text, binds to (`BindsTo=user-runtime-dir@<uid>.service`): whose
/// session a unit of a person's session is.
fn bound_person(body: &str) -> Option<u32> {
    body.lines()
        .filter_map(|line| line.strip_prefix("BindsTo="))
        .flat_map(str::split_whitespace)
        .find_map(|unit| {
            unit.strip_prefix("user-runtime-dir@")?
                .strip_suffix(".service")?
                .parse()
                .ok()
        })
}

/// Where `body`, the text of a unit of a person's session, departs from
/// what every one is (the brief 01-sessionunits; D-20261223-0720-3,
/// D-20261223-0822): stopped with the person's runtime directory
/// (`BindsTo=`), in that person's session slice alone, run as one named
/// account other than root, and told every variable of the session's one
/// environment ([`atomos_modules::desktop::session_environment`]). `None`
/// where it departs from none.
fn departs(body: &str) -> Option<String> {
    let Some(uid) = bound_person(body) else {
        return Some("binds to no person's runtime directory (BindsTo=)".to_owned());
    };
    let slice = atomos_peer::unit::session_slice(uid);
    if values_of(body, "Slice") != [slice.as_str()] {
        return Some(format!(
            "is not in {slice} alone: {:?}",
            values_of(body, "Slice")
        ));
    }
    match values_of(body, "User").as_slice() {
        [user] if *user != "root" && !user.is_empty() => {}
        users => return Some(format!("runs as no one person: {users:?}")),
    }
    let told = values_of(body, "Environment");
    atomos_modules::desktop::session_environment()
        .variables()
        .into_iter()
        .find(|(name, value)| !told.contains(&format!("{name}={value}").as_str()))
        .map(|(name, _)| format!("is not told the session's {name}"))
}

/// Whether `unit`, of `body`, is one of a person's session's that runs in
/// her session slice: one of [`personal`]'s but a kiosk's program, or any
/// unit but the login screen that says a session slice.
fn of_her_session_slice(unit: &str, body: &str) -> bool {
    (personal(unit) && unit != KIOSK_PROGRAM)
        || (unit != GREETER
            && values_of(body, "Slice")
                .iter()
                .any(|slice| slice.ends_with("-session.slice")))
}

/// The programs a golden case's text starts in a person's own manager:
/// each unit's `ExecStart=` under [`atomos_config::expectations::PERSON_UNITS`].
fn of_her_manager(text: &str) -> Vec<String> {
    text.split(&format!(
        "== {}/",
        atomos_config::expectations::PERSON_UNITS
    ))
    .skip(1)
    .flat_map(|entry| values_of(entry, "ExecStart").into_iter().map(str::to_owned))
    .collect()
}

/// Whether `unit` is one of the services a shutdown waits for, which
/// decision 0152 point 2 (amended 2026-12-28) places in systemd's own
/// `system.slice`, below no layer: the unit that puts the consoles back on
/// the screen, which a unit whose failure halts the machine starts as it
/// fails (decision 0269 point 3), and the one loader of the enforced
/// `AppArmor` profiles, its own among them, which it wants and starts
/// after (roadmap M4.9; the decision's amendment of 2026-12-31) -- every
/// layer's slice conflicts with
/// `shutdown.target`, and its stop would cancel the start the halt is to
/// wait for.
fn awaited(unit: &str) -> bool {
    unit == "atomos-consoles-halted.service" || unit == "atomos-apparmor-profiles.service"
}

/// The layer [`ASSIGNED`] gives `unit`, and [`Layer::Workload`] for any
/// other.
fn assigned(unit: &str) -> Layer {
    ASSIGNED
        .iter()
        .find(|(name, whole, _)| {
            if *whole {
                unit == *name
            } else {
                unit.starts_with(name)
            }
        })
        .map_or(Layer::Workload, |(_, _, layer)| *layer)
}

/// Verifies: REQ-BOOT-223. Requirement: decision 0152 §5 as amended
/// 2026-12-27 -- every service atomos writes, and every package's daemon it
/// confines or runs as shipped, says beside its slice how the kernel weighs
/// its processes when it picks what to kill for the machine's memory, once:
/// the workload's first, the base's last -- not immune -- unless its program
/// says a weight of its own, on its layer's side of the line between them:
/// a console's holder -- a desktop's, a kiosk's, the login screen's -- out
/// of the killer's reach by decision 0293, a desktop session's compositor
/// and the login screen's below a person's apps (the coordinator's ruling
/// of 2026-12-24), a cluster's agent between its pods and the base, so that
/// containerd, started before its kubelet weighs k3s, stands there too (the
/// coordinator's ruling of 2026-12-27).
/// Technique: exhaustive over every golden case's
/// services. Oracle: the coordinator's ruling of 2026-12-27 and proc(5)'s
/// `oom_score_adj`, -1000 immune: 500 for the workload's, -999 for every
/// layer of the base's, and each weight of a program's own named.
#[test]
fn every_service_weighs_to_the_kernel_s_killer_as_its_layer_is_killed() {
    let mut own = Vec::new();
    for (case, text) in goldens() {
        for (unit, body) in services(&text) {
            // A person's session's units and the login screen, in its
            // account's session slice, stand below no layer.
            if personal(&unit) || unit == GREETER {
                continue;
            }
            let said: Vec<i16> = body
                .lines()
                .filter_map(|line| line.strip_prefix("OOMScoreAdjust="))
                .map(|weight| weight.parse().expect("a weight"))
                .collect();
            let [weight] = said[..] else {
                panic!("{case}: {unit} says {said:?}:\n{body}");
            };
            let workload = assigned(&unit) == Layer::Workload;
            let its = if workload { 500 } else { -999 };
            if weight != its {
                assert_eq!(weight > -999, workload, "{case}: {unit}:\n{body}");
                own.push(format!("{unit} {weight}"));
            }
        }
    }
    own.sort();
    own.dedup();
    assert_eq!(
        own,
        [
            "atomos-desktop-console.service -1000",
            "atomos-desktop.service 0",
            "atomos-greeter-session-console.service -1000",
            "atomos-greeter-session.service 0",
            "atomos-kiosk-console.service -1000",
            "k3s.service -998"
        ]
    );
}

/// The slice `unit` is to run in, of the `golden` that writes it: its
/// `layer`'s -- or, for a template whose instances are all held together
/// by a bound written on a slice of their own (the update receiver's,
/// decision 0098's total), that slice, below the layer's: the layer's name
/// without `.slice`, a dash -- a step down systemd's tree, systemd.slice(5)
/// -- and the template's name, each byte but a letter, a digit, `:`, `_` and
/// `.` escaped as `\xNN` (systemd.unit(5), as `systemd-escape` writes it).
fn placed_in(unit: &str, layer: Layer, golden: &str) -> String {
    let within = layer.slice();
    let Some(template) = unit.strip_suffix("@.service") else {
        return within.to_owned();
    };
    let escaped: String = template
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b":_.".contains(&byte) {
                char::from(byte).to_string()
            } else {
                format!("\\x{byte:02x}")
            }
        })
        .collect();
    let own = format!("{}-{escaped}.slice", within.trim_end_matches(".slice"));
    if golden.contains(&format!(
        "== /etc/systemd/system/{own}.d/10-atomos-together.conf "
    )) {
        own
    } else {
        within.to_owned()
    }
}

/// Requirement: decision 0152 §2 as amended 2026-12-31 -- every service
/// atomos writes, and every package's daemon it confines or runs as
/// shipped, says `Slice=` the slice of the layer the decision assigns it,
/// once -- a template whose instances are held together a slice of their
/// own below it ([`placed_in`]) -- and in the workload a share of the
/// processors of its own, `CPUWeight=100`, once, and a unit a shutdown
/// waits for in `system.slice` with none; one nobody placed is in the
/// workload. Technique: exhaustive over every golden case's services,
/// each read back as systemd reads a unit and its drop-ins. Oracle:
/// [`ASSIGNED`], the decision's table, and systemd.resource-control(5) --
/// `Slice=` under `[Service]` places it, `CPUWeight=` weighs it.
#[test]
fn every_service_says_the_slice_of_the_layer_decision_0152_assigns_it() {
    let mut placed = std::collections::BTreeMap::<String, Layer>::new();
    for (case, text) in goldens() {
        for (unit, body) in services(&text) {
            let said: Vec<&str> = body
                .lines()
                .filter_map(|line| line.strip_prefix("Slice="))
                .collect();
            if unit == KIOSK_PROGRAM {
                // Its account's slice, `user-<uid>.slice`.
                assert!(
                    matches!(said.as_slice(), [slice] if slice
                        .strip_prefix("user-")
                        .and_then(|rest| rest.strip_suffix(".slice"))
                        .is_some_and(|uid| uid.parse::<u32>().is_ok())),
                    "{case}: {unit}:\n{body}"
                );
                continue;
            }
            if unit == GREETER {
                // Its account's session slice, `user-<uid>-session.slice`.
                assert!(
                    matches!(said.as_slice(), [slice] if slice
                        .strip_prefix("user-")
                        .and_then(|rest| rest.strip_suffix("-session.slice"))
                        .is_some_and(|uid| uid.parse::<u32>().is_ok())),
                    "{case}: {unit}:\n{body}"
                );
                continue;
            }
            if personal(&unit) {
                // Her session slice, of the person whose runtime directory
                // it is bound to.
                let slice = bound_person(&body).map(atomos_peer::unit::session_slice);
                assert_eq!(said.as_slice(), slice.as_slice(), "{case}: {unit}:\n{body}");
                continue;
            }
            if awaited(&unit) {
                assert_eq!(said, ["system.slice"], "{case}: {unit}:\n{body}");
                // Below no layer, in systemd's own slice at its default
                // sharing: no share of the processors of its own (§2 as
                // amended 2026-12-28 and 2026-12-31).
                assert!(
                    body.lines().all(|line| !line.starts_with("CPUWeight=")),
                    "{case}: {unit}:\n{body}"
                );
                placed.insert(unit.clone(), assigned(&unit));
                continue;
            }
            let layer = assigned(&unit);
            assert_eq!(
                said,
                [placed_in(&unit, layer, &text).as_str()],
                "{case}: {unit}:\n{body}"
            );
            // In the workload with a share of the processors of its own,
            // in the base with none (§2 as amended 2026-12-31).
            let weighed: Vec<&str> = body
                .lines()
                .filter_map(|line| line.strip_prefix("CPUWeight="))
                .collect();
            let share: &[&str] = if layer == Layer::Workload {
                &["100"]
            } else {
                &[]
            };
            assert_eq!(weighed, share, "{case}: {unit}:\n{body}");
            placed.insert(unit, layer);
        }
    }
    // Every row of the decision's table is a unit some case writes: a row
    // nothing matches would hold nothing to it.
    for (name, whole, layer) in ASSIGNED {
        let written = placed.iter().any(|(unit, placed)| {
            placed == layer
                && if *whole {
                    unit == name
                } else {
                    unit.starts_with(name)
                }
        });
        assert!(written, "{name}: no case writes a unit of that name");
    }
    for layer in Layer::ALL {
        assert!(
            placed.values().any(|placed| *placed == layer),
            "no case places a service in the {} layer: {placed:?}",
            layer.word()
        );
    }
}

/// Requirement: every program of a person's session is one unit of the
/// system's manager, in the person's session slice, with `BindsTo=` her
/// runtime directory, `User=` her and the session's one environment (the
/// brief 01-sessionunits; D-20261223-0720-3, D-20261223-0822) -- and no
/// unit of her own manager runs it besides. Technique: a property over
/// every golden case's services. Oracle: [`departs`], written from the
/// decisions; systemd.unit(5) for `BindsTo=`.
#[test]
fn every_program_of_a_person_s_session_is_one_unit_of_the_system_in_her_session_slice() {
    let mut held = 0;
    for (case, text) in goldens() {
        let theirs = of_her_manager(&text);
        let mut programs = std::collections::BTreeSet::new();
        for (unit, body) in services(&text) {
            if !of_her_session_slice(&unit, &body) {
                continue;
            }
            if let Some(departure) = departs(&body) {
                panic!("{case}: {unit} {departure}:\n{body}");
            }
            for program in values_of(&body, "ExecStart") {
                assert!(
                    programs.insert((bound_person(&body), program.to_owned())),
                    "{case}: {unit} runs {program}, which another unit of her session runs"
                );
                assert!(
                    !theirs.iter().any(|theirs| theirs == program),
                    "{case}: {unit} runs {program}, which her own manager runs too"
                );
            }
            held += 1;
        }
    }
    // The desktop's units and the sound stack's, at least.
    assert!(held >= 8, "{held} units of a person's session held");
}

/// Requirement: the property above refuses a unit of a person's session
/// written otherwise -- the breaker of its every clause. Technique: error
/// guessing, each clause of a real unit's text undone in turn. Oracle:
/// [`departs`] names the clause.
#[test]
fn a_unit_of_a_person_s_session_written_otherwise_departs() {
    let (_, text) = goldens()
        .into_iter()
        .find(|(case, _)| case == "desktop/a-person.txt")
        .expect("the desktop's golden case");
    let (_, body) = services(&text)
        .into_iter()
        .find(|(unit, _)| unit == "atomos-shell-panel.service")
        .expect("the panel's unit");
    assert_eq!(departs(&body), None, "{body}");
    let without = |prefix: &str| -> String {
        body.lines()
            .filter(|line| !line.starts_with(prefix))
            .flat_map(|line| [line, "\n"])
            .collect()
    };
    for (written, departure) in [
        (
            without("BindsTo="),
            "binds to no person's runtime directory (BindsTo=)",
        ),
        (
            without("Slice="),
            "is not in user-36398-session.slice alone",
        ),
        (without("User="), "runs as no one person"),
        (
            without("Environment=WAYLAND_DISPLAY="),
            "is not told the session's WAYLAND_DISPLAY",
        ),
        (
            body.replace("User=ada", "User=root"),
            "runs as no one person",
        ),
    ] {
        let said = departs(&written).unwrap_or_default();
        assert!(
            said.starts_with(departure),
            "{departure}: {said}\n{written}"
        );
    }
}

#[test]
fn an_operator_s_service_stands_above_the_base() {
    let services = goldens()
        .into_iter()
        .filter(|(case, _)| case.starts_with("services/"))
        .flat_map(|(_, text)| services(&text))
        .collect::<Vec<_>>();
    assert!(services.len() >= 2, "{services:?}");
    for (unit, body) in services {
        assert!(body.contains("\nSlice=workload.slice\n"), "{unit}:\n{body}");
    }
}

/// Verifies: REQ-BOOT-220. Technique: partition -- a step without what the
/// machine holds of its own, which the planner never makes. Oracle:
/// specification, the module's refusal.
#[test]
fn a_step_that_says_nothing_the_machine_holds_of_its_own_is_refused() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::sources::Sources;
    use atomos_modulekit::step::Step;
    let sandbox = common::sandboxes::Recording::default();
    let mut image = common::image();
    let written = atomos_modulekit::written::Written::default();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &written,
    };
    let step = Step::new(
        atomos_modules::layers::ID,
        "Place the base and the workload in slices of their own",
        atomos_modulekit::limit::Limit::minutes(1),
    );
    let refused = atomos_modules::layers::Layers
        .run(&step, &mut build)
        .expect_err("nothing of its own");
    assert!(
        refused
            .to_string()
            .contains("a step that says nothing the machine holds of its own"),
        "{}",
        atomos_error::said(&refused)
    );
}

/// Verifies: REQ-BOOT-220. Technique: equivalence partitioning -- nothing
/// held, every number at its edge, and the examples' images. Oracle: the
/// build's reckoning, to the byte.
#[test]
fn what_the_machine_holds_of_its_own_the_generator_reckons_as_the_build_does() {
    use atomos_config::layers as claimed;
    use atomos_layer_memory as laid;
    // The image carries what the requirements count, below its header.
    let carried = built("").text(laid::OWN_MEMORY_TEXT);
    let own = atomos_config::requirements::own(&common::alone(""));
    assert!(carried.ends_with(&own.text()), "{carried}");
    assert_eq!(laid::read_own(&carried).expect("read").held, own.held);
    // What the machine holds of its own: nothing, an image's of every kind
    // the requirements count, and one whose every number is at its edge --
    // each read by the layers' generator from the text the build writes,
    // number for
    // number.
    let nothing = atomos_layer_memory::Own {
        held: 0,
        kept: Vec::new(),
        above: (u64::MAX, 0),
        before: (0, 0, 0),
    };
    let edge = atomos_layer_memory::Own {
        held: u64::MAX,
        kept: vec![(1, u64::MAX), (u64::MAX, 0)],
        above: (0, u64::MAX),
        before: (u64::MAX, 2047, u64::MAX),
    };
    let mut owns = vec![nothing, edge];
    for example in [
        "office/gw01.atomos.yaml",
        "lobby/kiosk01.atomos.yaml",
        "laptop-desktop/kq7zvx.atomos.yaml",
        "studio/files.atomos.yaml",
        "company/gw-berlin.atomos.yaml",
        "ci/runner.atomos.yaml",
    ] {
        let (config, _) = common::assembled(example);
        owns.push(atomos_config::requirements::own(&config));
    }
    for own in &owns {
        let read = laid::read_own(&own.text()).expect("the generator reads it");
        assert_eq!(&read, own, "{}", own.text());
        // The build's reckoning of the workload's bound, the requirements',
        // is the one the generator lays from what it read, to the byte.
        for total in [
            0,
            1,
            300 << 20,
            1_235_152_896,
            (2 << 30) - 4096,
            4 << 30,
            16 << 30,
            1 << 40,
            u64::MAX,
        ] {
            for kept in [0, 8, 38, 100] {
                assert_eq!(
                    claimed::workload_room(total, kept, own).unwrap_or(0),
                    atomos_layer_memory::of(total, kept, read.within(total)).most,
                    "{total}, {kept}%"
                );
            }
        }
    }
}

/// Requirement: decision 0152 §5 -- the workload's swap is a quarter of
/// the compressed swap the memory module keeps in half of the memory, and
/// the texts the generator fills in are the ones the module writes, each
/// filled in whole. Technique: the image every machine gets, its texts
/// filled for one machine. Oracle: the memory module's `zram-size` and
/// systemd.resource-control(5)'s settings, each given a value.
#[test]
fn the_generator_fills_in_whole_the_texts_the_module_writes() {
    use atomos_layer_memory as laid;
    assert!(
        built("")
            .text("/etc/systemd/zram-generator.conf")
            .contains("\nzram-size = ram / 2\n")
    );
    assert_eq!(laid::SWAP_PARTS, 2 * 4);
    let built = built("");
    let memory = laid::of(4 << 30, 0, 0);
    for text in [laid::BASE_MEMORY_TEXT, laid::WORKLOAD_MEMORY_TEXT] {
        let written = built.text(text);
        assert!(written.contains("[Slice]\n"), "{text}: {written}");
        let filled = memory.filled(&written).expect("filled in");
        assert!(
            filled.lines().all(|line| !line.ends_with('=')),
            "{text}: {filled}"
        );
    }
    // And the generator is placed on every image, where systemd runs it.
    assert_eq!(
        built
            .image
            .entry("/etc/systemd/system-generators/atomos-layers-generator")
            .map(|entry| entry.content.clone()),
        Some(atomos_modulekit::rootfs::Content::Symlink(
            atomos_programs::LAYERS_GENERATOR.path.to_owned()
        ))
    );
}

/// Requirement: decision 0152, the claims `k3s:pods_tasks` and its
/// neighbours -- a pod's and k3s's part of the workload's tasks, what k3s
/// holds alone and for each pod, and the most pods a member runs, as
/// atomos-node gives the kubelet them, are the numbers the claims ask.
/// Technique: each of atomos-node's constants beside the claims' own.
/// Oracle: the claims' constants.
#[test]
fn the_kubelet_is_given_the_tasks_the_claims_ask() {
    assert_eq!(
        atomos_node::kubelet::POD_PARTS,
        atomos_config::project::POD_PARTS
    );
    assert_eq!(
        atomos_node::kubelet::K3S_PARTS,
        atomos_config::project::K3S_PARTS
    );
    assert_eq!(
        atomos_node::kubelet::K3S_ALONE,
        atomos_config::project::K3S_ALONE
    );
    assert_eq!(
        atomos_node::kubelet::K3S_PER_POD,
        atomos_config::project::K3S_PER_POD
    );
    assert_eq!(
        atomos_node::kubelet::MOST_PODS,
        atomos_config::project::MOST_PODS
    );
}

/// Verifies: REQ-BOOT-210. Requirement: decision 0152 §3 and §4 -- the
/// numbers the image's two texts are filled with on one machine: the base's
/// floor, and the workload's throttle, bound, swap and tasks. Technique:
/// boundary values -- each memory where one of the decision's rules turns
/// (the floor's quarter to its least at 512 MiB, its least to its eighth at
/// 1 GiB, its eighth to its most at 8 GiB, the room's quarter to its
/// gibibyte at 4 GiB and to its twentieth at 20 GiB), on it and 40 bytes
/// either side, a kiosk's and the least and a large machine -- with nothing
/// kept beside and with a seat session's 38 % read from its units.
/// Oracle: the decision's table, worded turn by turn in
/// [`decision_0152_numbers`], apart from `atomos_layer_memory`'s clamps.
#[test]
fn the_image_s_texts_are_filled_with_decision_0152_s_numbers_on_and_beside_each_turn() {
    use atomos_layer_memory as laid;
    let built = built("");
    let mut totals = vec![256_u64 << 20, 972_488_704, 256 << 30];
    for turn in [512_u64 << 20, 1 << 30, 4 << 30, 8 << 30, 20 << 30] {
        totals.extend([turn - 40, turn, turn + 40]);
    }
    for kept in [0_u8, 38] {
        let root = kept_beside(kept);
        let read =
            laid::kept(root.path()).unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
        assert_eq!(read, kept, "what the seat session's units keep");
        for &total in &totals {
            let memory = laid::of(total, read, 0);
            let filled = |text: &str| {
                memory
                    .filled(&built.text(text))
                    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)))
            };
            let base = filled(laid::BASE_MEMORY_TEXT);
            let workload = filled(laid::WORKLOAD_MEMORY_TEXT);
            let [floor, high, most, swap, tasks] = decision_0152_numbers(total, kept);
            let at = format!("MemTotal {total}, kept {kept}%");
            assert_eq!(number_given(&base, "MemoryMin"), floor, "the floor, {at}");
            assert_eq!(
                number_given(&workload, "MemoryHigh"),
                high,
                "the throttle, {at}"
            );
            assert_eq!(
                number_given(&workload, "MemoryMax"),
                most,
                "the bound, {at}"
            );
            assert_eq!(
                number_given(&workload, "MemorySwapMax"),
                swap,
                "the swap, {at}"
            );
            assert_eq!(
                number_given(&workload, "TasksMax"),
                tasks,
                "the tasks, {at}"
            );
        }
    }
}

/// Decision 0152's numbers for a machine of `total` bytes whose image's
/// other slices keep `kept` percent of it, as §3 and §4 word them, one turn
/// at a time: the base's floor, and the workload's throttle, bound, swap and
/// tasks.
fn decision_0152_numbers(total: u64, kept: u8) -> [u64; 5] {
    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;
    // §3: an eighth, at least 128 MiB, at most 1 GiB, never above a quarter.
    let floor = if total < 512 * MIB {
        total / 4
    } else if total < GIB {
        128 * MIB
    } else if total < 8 * GIB {
        total / 8
    } else {
        GIB
    };
    // §4: the room a twentieth, at least a gibibyte or a quarter, whichever
    // is less, and the workload's swap, an eighth, whole beside it.
    let room = if total < 4 * GIB {
        total / 4
    } else if total < 20 * GIB {
        GIB
    } else {
        total / 20
    };
    let swap = total / 8;
    let beside =
        u64::try_from(u128::from(total) * u128::from(kept) / 100).expect("below the memory");
    let most = total.saturating_sub(floor + room + swap + beside);
    // A twentieth below the bound; half of the throttle in processes of
    // 280 KiB each, and one at the least.
    let high = most.saturating_sub(total / 20);
    let tasks = (high / 2 / (280 << 10)).max(1);
    [floor, high, most, swap, tasks]
}

/// The number `text` gives `directive`.
fn number_given(text: &str, directive: &str) -> u64 {
    text.lines()
        .find_map(|line| line.strip_prefix(directive)?.strip_prefix('='))
        .and_then(|number| number.parse().ok())
        .unwrap_or_else(|| panic!("no number for {directive}= in:\n{text}"))
}

/// The units of an image whose other slices keep `kept` percent: none, or a
/// seat session's -- its logins' protection, 30 %, and its services' floor,
/// 8 %.
fn kept_beside(kept: u8) -> tempfile::TempDir {
    units(if kept == 0 {
        &[]
    } else {
        &[
            ("user.slice.d/20-atomos-logins.conf", "MemoryLow=30%\n"),
            ("system.slice.d/20-atomos-services.conf", "MemoryMin=8%\n"),
        ]
    })
}

/// Requirement: what the image's two texts are filled with at each of the
/// boundaries of memory stays as it was recorded, comments and order
/// included -- a regression record beside the test above, which holds the
/// numbers to the decision. Technique: the filled texts of the same
/// machines, with nothing kept beside and with a seat session's 38 %, held
/// to their golden file. Oracle: none of its own; a difference is read
/// against `the_image_s_texts_are_filled_with_decision_0152_s_numbers_on_and_beside_each_turn`
/// before it is blessed.
#[test]
fn the_image_s_texts_filled_at_each_boundary_of_the_memory_stay_as_recorded() {
    use atomos_layer_memory as laid;
    let built = built("");
    let mut out = String::new();
    for kept in [0_u8, 38] {
        let root = kept_beside(kept);
        for total in [
            256_u64 << 20,
            512 << 20,
            1 << 30,
            972_488_704,
            4 << 30,
            8 << 30,
            16 << 30,
            20 << 30,
            256 << 30,
        ] {
            let memory = laid::of(
                total,
                laid::kept(root.path())
                    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))),
                0,
            );
            for (slice, text) in [
                (laid::BASE, laid::BASE_MEMORY_TEXT),
                (laid::WORKLOAD, laid::WORKLOAD_MEMORY_TEXT),
            ] {
                let drop_in = format!("{slice}.d/{}", laid::DROP_IN);
                let filled = memory
                    .filled(&built.text(text))
                    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
                let _ = writeln!(
                    out,
                    "== MemTotal {total}, kept {kept}%: /run/systemd/generator/{drop_in}"
                );
                out.push_str(&filled);
            }
        }
    }
    common::golden_text("layers/laid-at-each-boundary", &out);
}

/// Verifies: REQ-BOOT-220. Requirement: decision 0152 §5 as amended
/// 2026-12-27 -- on every
/// machine an image starts on, from its least memory on, the workload's
/// bound and its swap whole fit within its `MemTotal` beside what the
/// machine holds of its own, and beside the base's floor and what its other
/// slices keep: the build holds the image to
/// a least memory where they do, and no machine above it falls short.
/// Technique: a sweep of sizes from each example's least memory, a page
/// past 2 GiB among them. Oracle: the sum, added apart.
#[test]
fn every_example_s_workload_swap_and_own_fit_from_its_least_memory_on() {
    use atomos_config::requirements::{Image, derived, mem_total};
    for example in [
        "office/gw01.atomos.yaml",
        "office/files.atomos.yaml",
        "lobby/kiosk01.atomos.yaml",
        "laptop-desktop/kq7zvx.atomos.yaml",
        "studio/router.atomos.yaml",
        "studio/files.atomos.yaml",
        "studio/intranet.atomos.yaml",
        "studio/desk.atomos.yaml",
        "company/gw-berlin.atomos.yaml",
        "company/files.atomos.yaml",
        "company/laptop.atomos.yaml",
        "ci/runner.atomos.yaml",
    ] {
        let (config, _) = common::assembled(example);
        let own = atomos_config::requirements::own(&config);
        let kept = atomos_config::memory::Shares::of(&config).kept();
        // The least memory of the image with no boot image at all, which a
        // built one's is never below.
        let least = derived(&config, &Image { uki: 0, fixed: 0 }).minimum.memory;
        let step = 4 << 20;
        for memory in (least / step..=(32 << 30) / step)
            .map(|steps| steps * step)
            .chain([least, (2 << 30) + 4096])
            .filter(|memory| *memory >= least)
        {
            let total = mem_total(memory);
            let laid = atomos_layer_memory::of(total, kept, own.within(total));
            let swap = total / atomos_layer_memory::SWAP_PARTS;
            assert!(laid.most > 0, "{example} at {memory}");
            assert!(
                laid.most + swap + own.within(total) <= total,
                "{example} at {memory}: {laid:?}"
            );
            assert!(
                laid.most + swap + laid.floor + laid.kept <= total,
                "{example} at {memory}: {laid:?}"
            );
        }
    }
}

#[test]
fn the_claims_work_out_on_any_machine_what_the_generator_lays_over_the_slices() {
    // The claim's own arithmetic, run by bash on a machine of each size, and
    // the numbers the generator lays: the same to the byte -- not merely the
    // same constants.
    let claims = atomos_config::expectations::derive(&common::alone(""));
    let Some(atomos_config::expectations::Check::CommandSucceeds { argv }) = claims
        .iter()
        .find(|claim| claim.id == "layers:workload_bounded")
        .map(|claim| &claim.check)
    else {
        panic!("the workload's bounds are claimed by a command");
    };
    let script = argv.last().expect("its script");
    let begun = script
        .find("total=$(awk")
        .expect("where it reads the memory");
    let read = script[begun..].find("; ").expect("the reading's end") + begun + 2;
    let ended = script
        .find("page() {")
        .expect("where it works the numbers out");
    let worked_out = &script[read..ended];
    // The image's units: none beside the base's and the workload's, and a
    // seat session's -- its logins' protection and its services' floor --
    // read by the generator as by the claim.
    let none = units(&[]);
    let seat = units(&[
        (
            "user.slice.d/20-atomos-logins.conf",
            "[Slice]\nMemoryMax=60%\nMemorySwapMax=15%\nMemoryLow=30%\n",
        ),
        (
            "user-.slice.d/20-atomos-account.conf",
            "[Slice]\nMemoryMax=55%\n",
        ),
        (
            "system.slice.d/20-atomos-services.conf",
            "[Slice]\nMemoryMin=8%",
        ),
        ("system.slice.d/10-earlier.conf", "[Slice]\nMemoryMin=50%\n"),
        (
            "base.slice.d/50-atomos-memory.conf",
            "[Slice]\nMemoryMin=12%\n",
        ),
    ]);
    // And drop-ins spelled as systemd reads them too, which both read one
    // way: spaces around and inside, a line that assigns nothing, a comment,
    // a directive that only begins alike, names that sort apart by case.
    let odd = units(&[
        (
            "machine.slice.d/b.conf",
            "  MemoryLow = 1 2 %  \nMemoryLow\n#MemoryMin=50%\nMemoryMinimum=9%\n",
        ),
        ("machine.slice.d/B.conf", "MemoryLow=40%\n"),
        ("system.slice.d/x.conf", "MemoryMin=0\nMemoryLow=0%"),
    ]);
    let mut kept = Vec::new();
    for root in [&none, &seat, &odd] {
        let units = root
            .path()
            .join(atomos_layer_memory::UNITS.trim_start_matches('/'));
        let root = root.path();
        kept.push((
            atomos_layer_memory::kept(root).expect("what the slices keep"),
            units,
        ));
    }
    assert_eq!(
        kept.iter().map(|(kept, _)| *kept).collect::<Vec<_>>(),
        // `B.conf` before `b.conf` in byte order, as systemd sorts them: the
        // later 12 % is the slice's.
        [0, 38, 12]
    );
    // What the machine holds of its own, as the image carries it.
    let owned = tempfile::tempdir().expect("a directory of the test's own");
    let owns = carried_owns(owned.path());
    for ((share, units), (own, own_memory)) in kept
        .iter()
        .flat_map(|kept| owns.iter().map(move |own| (kept, own)))
    {
        for total in [
            256_u64 << 20,
            1 << 30,
            972_488_704,
            1_235_152_896,
            (2 << 30) + 4096 * 7,
            4_070_842_368,
            16 << 30,
            256 << 30,
        ] {
            let said = atomos_testkit::run::command("bash")
                .args([
                    "-c",
                    &format!(
                        "set -u; fail() {{ echo \"$1\" >&2; exit 1; }}; total={total} units={} \
                         own_memory={}; {worked_out}echo $floor $most $high $swap $tasks",
                        units.display(),
                        own_memory.display()
                    ),
                ])
                .output()
                .expect("bash runs");
            let memory = atomos_layer_memory::of(total, *share, own.within(total));
            assert_eq!(
                String::from_utf8_lossy(&said.stdout).trim(),
                format!(
                    "{} {} {} {} {}",
                    memory.floor, memory.most, memory.high, memory.swap, memory.tasks
                ),
                "{total}, {share}%: {}",
                String::from_utf8_lossy(&said.stderr)
            );
        }
    }
}

/// What the machine holds of its own, as images carry it in files under
/// `directory`: nothing, and a router's and a seat's as the build writes
/// them, its header above -- each as the layers' generator reads it, and
/// its file.
fn carried_owns(
    directory: &std::path::Path,
) -> Vec<(atomos_layer_memory::Own, std::path::PathBuf)> {
    let mut owns = Vec::new();
    for example in ["", "office/gw01.atomos.yaml", "lobby/kiosk01.atomos.yaml"] {
        let text = if example.is_empty() {
            // Above the most a byte count of bash's holds, no size is.
            "held 0\nabove 9223372036854775807 0\nbefore 0 0 0\n".to_owned()
        } else {
            let (config, _) = common::assembled(example);
            format!(
                "# written by the build\n\n{}",
                atomos_config::requirements::own(&config).text()
            )
        };
        let path = directory.join(owns.len().to_string());
        std::fs::write(&path, &text).expect("written");
        let own = atomos_layer_memory::read_own(&text).expect("the generator reads it");
        owns.push((own, path));
    }
    owns
}

/// Requirement: decision 0152 as amended 2026-12-26 (the review of that
/// day, finding 3) -- the slices whose size kept the build refuses
/// (`atomos_layer_memory::beside`) are the slices whose size kept
/// the layers' generator refuses at every start, so no built image reaches
/// that refusal. Technique: equivalence partitioning of unit names, a size
/// kept over each. Oracle: the generator's one reader of the image's
/// drop-ins.
#[test]
fn the_slices_whose_size_the_build_refuses_are_the_ones_the_generator_refuses() {
    for unit in [
        "user.slice",
        "system.slice",
        "machine.slice",
        "base.slice",
        "workload.slice",
        "base-agent.slice",
        "user-.slice",
        "system-modprobe.slice",
        "modprobe@.service",
        "session-.scope",
    ] {
        let image = units(&[(&format!("{unit}.d/20-atomos-kept.conf"), "MemoryMin=16M\n")]);
        let refused = atomos_layer_memory::kept(image.path()).is_err();
        assert_eq!(refused, atomos_layer_memory::beside(unit), "{unit}");
    }
}

/// An image's root of the test's own whose units are `drop_ins`, each a
/// path under its units' directory and its text.
fn units(drop_ins: &[(&str, &str)]) -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    for (path, text) in drop_ins {
        let path = root
            .path()
            .join(atomos_layer_memory::UNITS.trim_start_matches('/'))
            .join(path);
        std::fs::create_dir_all(path.parent().expect("its slice's"))
            .and_then(|()| std::fs::write(&path, text))
            .expect("written");
    }
    root
}

/// What systemd showed of each unit of [`read_by_systemd`]'s.
struct Shown {
    base: String,
    workload: String,
    manager: String,
    service: String,
}

/// The slices as the module writes them for every image, the bounds
/// `atomos-layers-generator` lays over them on a machine of `total` bytes, the service
/// manager's drop-in, and a service of the network's placed beneath the
/// base: all as systemd reads them from a directory of their own, what it
/// shows of each unit.
fn read_by_systemd(total: u64) -> Shown {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-layers-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let built = built("");
    let memory = atomos_layer_memory::of(total, 0, 0);
    // The drop-ins as the generator lays them: the module's text, filled in.
    let laid = |text: &str| memory.filled(&built.text(text)).expect("filled in");
    for (slice, laid) in [
        ("base.slice", laid(atomos_layer_memory::BASE_MEMORY_TEXT)),
        (
            "workload.slice",
            laid(atomos_layer_memory::WORKLOAD_MEMORY_TEXT),
        ),
    ] {
        std::fs::write(
            directory.join(slice),
            built.text(&format!("/etc/systemd/system/{slice}")),
        )
        .expect("the slice");
        let drop_ins = directory.join(format!("{slice}.d"));
        std::fs::create_dir_all(&drop_ins).expect("a directory for the drop-in");
        std::fs::write(drop_ins.join("50-atomos-memory.conf"), laid).expect("the drop-in");
    }
    // The scope systemd keeps itself in is its own, made at its start; the
    // image only lays a drop-in over it.
    let manager = format!("{}.d", atomos_config::layers::MANAGER);
    std::fs::create_dir_all(directory.join(&manager)).expect("a directory for the drop-in");
    std::fs::write(
        directory.join(&manager).join("50-atomos-cpu.conf"),
        built.text(&format!("/etc/systemd/system/{manager}/50-atomos-cpu.conf")),
    )
    .expect("the drop-in");
    std::fs::write(
        directory.join("atomos-layers-test.service"),
        "[Service]\nSlice=base-network.slice\nExecStart=/bin/true\n",
    )
    .expect("the service");
    std::fs::write(
        directory.join("atomos-test.target"),
        "[Unit]\nWants=base.slice workload.slice atomos-layers-test.service\n",
    )
    .expect("the target");
    let out = atomos_testkit::run::command("/usr/lib/systemd/systemd")
        .args([
            "--test",
            "--system",
            "--unit=atomos-test.target",
            "--no-pager",
        ])
        .env("SYSTEMD_UNIT_PATH", directory)
        .output()
        .expect("systemd runs in test mode");
    let complaints: Vec<String> = String::from_utf8_lossy(&out.stderr)
        .lines()
        .filter(|line| {
            line.contains(".slice")
                || line.contains(atomos_config::layers::MANAGER)
                || line.contains("50-atomos-")
        })
        .map(str::to_owned)
        .collect();
    assert!(complaints.is_empty(), "{complaints:?}");
    let printed = String::from_utf8_lossy(&out.stdout).into_owned();
    let section = |name: &str| {
        printed
            .split("→ Unit ")
            .find(|section| section.starts_with(&format!("{name}:")))
            .unwrap_or_else(|| panic!("systemd did not load {name}:\n{printed}"))
            .to_owned()
    };
    Shown {
        base: section("base.slice"),
        workload: section("workload.slice"),
        manager: section(atomos_config::layers::MANAGER),
        service: section("atomos-layers-test.service"),
    }
}

/// The property `name` of a unit, of what systemd showed of its `section`.
fn property(section: &str, name: &str) -> String {
    section
        .lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix(&format!("{name}: ")))
        .unwrap_or_else(|| panic!("no {name} in:\n{section}"))
        .to_owned()
}

#[test]
#[ignore = "an oracle: needs systemd, and the mechanism stage runs it"]
fn systemd_reads_the_layers_slices_and_the_bounds_the_generator_lays_over_them() {
    for total in [1_u64 << 30, 4 << 30, 64 << 30] {
        let memory = atomos_layer_memory::of(total, 0, 0);
        let Shown {
            base,
            workload,
            manager,
            service,
        } = read_by_systemd(total);
        assert_eq!(
            property(&base, "MemoryMin"),
            memory.floor.to_string(),
            "{base}"
        );
        assert_eq!(property(&workload, "MemoryHigh"), memory.high.to_string());
        assert_eq!(property(&workload, "MemoryMax"), memory.most.to_string());
        assert_eq!(
            property(&workload, "MemorySwapMax"),
            memory.swap.to_string(),
            "{workload}"
        );
        assert_eq!(
            property(&base, "CPUWeight"),
            atomos_config::layers::BASE_CPU.to_string()
        );
        assert_eq!(
            property(&workload, "CPUWeight"),
            atomos_config::layers::WORKLOAD_CPU.to_string()
        );
        // PID 1's own scope, which systemd makes at its start and the image
        // only lays a drop-in over, at the base's share (measurement 0491).
        assert_eq!(
            property(&manager, "CPUWeight"),
            atomos_config::layers::MANAGER_CPU.to_string(),
            "{manager}"
        );
        // The workload's tasks, as many processes as half of its throttle
        // holds: a number of this machine's, not a share systemd resolves
        // against the kernel's limits as it reads the slice.
        assert_eq!(
            property(&workload, "TasksMax"),
            memory.tasks.to_string(),
            "{workload}"
        );
        // A unit placed in a base layer's slice is beneath the base: the
        // slice systemd puts it in, and that slice's own parent.
        assert_eq!(
            property(&service, "Slice"),
            "base-network.slice",
            "{service}"
        );
    }
}
