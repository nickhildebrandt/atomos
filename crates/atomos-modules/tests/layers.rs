// SPDX-License-Identifier: Apache-2.0

//! The layers (decision 0152): every unit a module writes is placed in the
//! slice of the layer the decision assigns it, the operator's services above
//! the base; the
//! numbers `atomos-init` lays over the slices are the ones the claims work
//! out; and systemd reads the slices and the bounds laid over them as they
//! are meant.

mod common;

use atomos_config::layers::Layer;

use common::built;

/// Every golden case's text, by its path under `tests/golden/`.
fn goldens() -> Vec<(String, String)> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    let mut out = Vec::new();
    for module in std::fs::read_dir(&root).expect("the golden cases") {
        let module = module.expect("an entry").path();
        for case in std::fs::read_dir(&module).expect("a module's cases") {
            let case = case.expect("an entry").path();
            let text = std::fs::read_to_string(&case).expect("a case's text");
            let name = case
                .strip_prefix(&root)
                .expect("under the root")
                .display()
                .to_string();
            out.push((name, text));
        }
    }
    out.sort();
    assert!(out.len() > 40, "{}", out.len());
    out
}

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
    // Storage: the pools, their room and keys, the ARC's share of memory,
    // what looks after them, and a restore carried out before the datasets
    // mount.
    ("atomos-pool-", false, Layer::Storage),
    ("atomos-early-key.service", true, Layer::Storage),
    ("atomos-early-unlock.service", true, Layer::Storage),
    ("atomos-scrub-", false, Layer::Storage),
    ("atomos-trim-", false, Layer::Storage),
    ("atomos-device-errors-", false, Layer::Storage),
    ("atomos-restore-", false, Layer::Storage),
    ("zfs-zed.service", true, Layer::Storage),
    ("atomos-zfs-arc.service", true, Layer::Storage),
    // The network: the firewall, the size of its connection table and its
    // sets, links, the ingress program, DHCP, the resolver and the clock
    // taken from the network.
    ("nftables.service", true, Layer::Network),
    ("atomos-connection-table.service", true, Layer::Network),
    ("atomos-feeds-sets.service", true, Layer::Network),
    ("atomos-feeds-load.service", true, Layer::Network),
    ("NetworkManager.service", true, Layer::Network),
    ("NetworkManager-wait-online.service", true, Layer::Network),
    ("NetworkManager-dispatcher.service", true, Layer::Network),
    ("wpa_supplicant.service", true, Layer::Network),
    ("atomos-ingress", false, Layer::Network),
    ("atomos-kea@", false, Layer::Network),
    ("atomos-lease-names.service", true, Layer::Network),
    ("unbound.service", true, Layer::Network),
    ("atomos-time.service", true, Layer::Network),
    ("atomos-time-wait.service", true, Layer::Network),
    ("atomos-time-serve.service", true, Layer::Network),
    // Trust: the vault, the keyring, the serial line's password agent and
    // the machine's SSH host key.
    ("atomos-vault-", false, Layer::Trust),
    ("atomos-keyring.service", true, Layer::Trust),
    ("atomos-ask-password-serial.service", true, Layer::Trust),
    ("atomos-ssh-host-key", false, Layer::Trust),
    // The agent: logins, the journal's retention and shipping, the
    // machine's health, its updates, its backups, its domain and the feeds
    // it fetches.
    ("ssh.service", true, Layer::Agent),
    ("sshd-keygen.service", true, Layer::Agent),
    ("atomos-time-retain-journal.service", true, Layer::Agent),
    ("atomos-node-journal.service", true, Layer::Agent),
    ("atomos-sensors.service", true, Layer::Agent),
    ("atomos-memory-errors.service", true, Layer::Agent),
    ("smartmontools.service", true, Layer::Agent),
    ("atomos-update", false, Layer::Agent),
    ("atomos-backup-", false, Layer::Agent),
    ("atomos-dyndns.service", true, Layer::Agent),
    ("atomos-feeds.service", true, Layer::Agent),
];

/// The units of a person's session that run in their account's slice,
/// `user-<uid>.slice`, below no layer: the owner's decision that a person's
/// session's programs run there (2026-12-23, 07:20 and 08:22; decision
/// 0209), which decision 0152's table does not place: her session manager
/// and the four parts of her shell, each a unit of the system run as her.
const PERSONAL: [&str; 5] = [
    "atomos-session-manager.service",
    "atomos-shell-panel.service",
    "atomos-shell-overview.service",
    "atomos-shell-switcher.service",
    "atomos-shell-close-dialog.service",
];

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

/// Requirement: decision 0152 §2 -- every service atomos writes, and every
/// package's daemon it confines or runs as shipped, says `Slice=` the slice
/// of the layer the decision assigns it, once -- a template whose instances
/// are held together a slice of their own below it ([`placed_in`]); one
/// nobody placed is in the workload. Technique: exhaustive over every golden
/// case's services, each read back as systemd reads a unit and its
/// drop-ins. Oracle: [`ASSIGNED`], the decision's table, and
/// systemd.resource-control(5) -- `Slice=` under `[Service]` places it.
#[test]
fn every_service_says_the_slice_of_the_layer_decision_0152_assigns_it() {
    let mut placed = std::collections::BTreeMap::<String, Layer>::new();
    for (case, text) in goldens() {
        for (unit, body) in services(&text) {
            let said: Vec<&str> = body
                .lines()
                .filter_map(|line| line.strip_prefix("Slice="))
                .collect();
            if PERSONAL.contains(&unit.as_str()) {
                assert!(
                    matches!(said.as_slice(), [slice] if slice.starts_with("user-")
                        && std::path::Path::new(slice)
                            .extension()
                            .is_some_and(|extension| extension == "slice")),
                    "{case}: {unit}:\n{body}"
                );
                continue;
            }
            let layer = assigned(&unit);
            assert_eq!(
                said,
                [placed_in(&unit, layer, &text).as_str()],
                "{case}: {unit}:\n{body}"
            );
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

#[test]
fn what_atomos_init_lays_over_the_slices_is_what_the_claims_work_out() {
    use atomos_config::layers as claimed;
    use atomos_init::layers as laid;
    assert_eq!(laid::FLOOR_LEAST, claimed::FLOOR_LEAST);
    assert_eq!(laid::FLOOR_MOST, claimed::FLOOR_MOST);
    assert_eq!(laid::FLOOR_PARTS, claimed::FLOOR_PARTS);
    assert_eq!(laid::HEADROOM_PARTS, claimed::HEADROOM_PARTS);
    assert_eq!(laid::HEADROOM_LEAST, claimed::HEADROOM_LEAST);
    assert_eq!(laid::SWAP_PARTS, claimed::SWAP_PARTS);
    assert_eq!(laid::THROTTLE_PARTS, claimed::THROTTLE_PARTS);
    assert_eq!(format!("/{}", laid::BASE_MEMORY), claimed::BASE_MEMORY);
    assert_eq!(
        format!("/{}", laid::WORKLOAD_MEMORY),
        claimed::WORKLOAD_MEMORY
    );
    assert_eq!(
        format!("/{}", laid::BASE_MEMORY_TEXT),
        claimed::BASE_MEMORY_TEXT
    );
    assert_eq!(
        format!("/{}", laid::WORKLOAD_MEMORY_TEXT),
        claimed::WORKLOAD_MEMORY_TEXT
    );
    // The workload's swap is a quarter of the compressed swap the memory
    // module keeps in half of the memory: an eighth of it.
    assert!(
        built("")
            .text("/etc/systemd/zram-generator.conf")
            .contains("\nzram-size = ram / 2\n")
    );
    assert_eq!(claimed::SWAP_PARTS, 2 * 4);
    // And the texts it fills in are the ones the module writes, each of
    // which it fills in whole.
    let built = built("");
    let memory = laid::of(4 << 30);
    for text in [laid::BASE_MEMORY_TEXT, laid::WORKLOAD_MEMORY_TEXT] {
        let written = built.text(&format!("/{text}"));
        assert!(written.contains("[Slice]\n"), "{text}: {written}");
        let filled = memory.filled(&written).expect("filled in");
        assert!(
            filled.lines().all(|line| !line.ends_with('=')),
            "{text}: {filled}"
        );
    }
}

#[test]
fn the_claims_work_out_on_any_machine_what_atomos_init_lays_over_the_slices() {
    // The claim's own arithmetic, run by bash on a machine of each size, and
    // the numbers atomos-init lays: the same to the byte -- not merely the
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
    for total in [
        256_u64 << 20,
        1 << 30,
        (2 << 30) + 4096 * 7,
        4_070_842_368,
        16 << 30,
        256 << 30,
    ] {
        let said = atomos_testkit::run::command("bash")
            .args([
                "-c",
                &format!("set -u; total={total}; {worked_out}echo $floor $most $high $swap"),
            ])
            .output()
            .expect("bash runs");
        let memory = atomos_init::layers::of(total);
        assert_eq!(
            String::from_utf8_lossy(&said.stdout).trim(),
            format!(
                "{} {} {} {}",
                memory.floor, memory.most, memory.high, memory.swap
            ),
            "{total}: {}",
            String::from_utf8_lossy(&said.stderr)
        );
    }
}

/// The slices as the module writes them for every image, the bounds
/// `atomos-init` lays over them on a machine of `total` bytes, and a
/// service of the network's placed beneath the base: all as systemd reads
/// them from a directory of their own, what it shows of each slice.
fn read_by_systemd(total: u64) -> (String, String, String) {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-layers-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let built = built("");
    let memory = atomos_init::layers::of(total);
    // The drop-ins as atomos-init lays them: the module's text, filled in.
    let laid = |text: &str| {
        memory
            .filled(&built.text(&format!("/{text}")))
            .expect("filled in")
    };
    for (slice, laid) in [
        ("base.slice", laid(atomos_init::layers::BASE_MEMORY_TEXT)),
        (
            "workload.slice",
            laid(atomos_init::layers::WORKLOAD_MEMORY_TEXT),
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
        .filter(|line| line.contains(".slice") || line.contains("50-atomos-memory"))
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
    (
        section("base.slice"),
        section("workload.slice"),
        section("atomos-layers-test.service"),
    )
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
fn systemd_reads_the_layers_slices_and_the_bounds_atomos_init_lays_over_them() {
    for total in [1_u64 << 30, 4 << 30, 64 << 30] {
        let memory = atomos_init::layers::of(total);
        let (base, workload, service) = read_by_systemd(total);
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
        // The share of the most tasks this machine's kernel allows, which
        // systemd resolves as it reads the slice: the lesser of its
        // `pid_max` and its `threads-max`.
        let most = ["/proc/sys/kernel/pid_max", "/proc/sys/kernel/threads-max"]
            .map(|path| {
                std::fs::read_to_string(path)
                    .expect("the kernel's limit")
                    .trim()
                    .parse::<u64>()
                    .expect("a number")
            })
            .into_iter()
            .min()
            .expect("two");
        assert_eq!(
            property(&workload, "TasksMax"),
            (most * u64::from(atomos_modules::systemd::slices::WORKLOAD_TASKS) / 100).to_string(),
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
