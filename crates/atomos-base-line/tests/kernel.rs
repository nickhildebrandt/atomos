// SPDX-License-Identifier: Apache-2.0

//! The line's kernel: its configuration atomos's own, each departure from
//! Linux's defaults stated once by a fragment or a switch, with its reason
//! (brief kernelownconfig), and held to kernel-hardening-checker's budget:
//! what the checker finds of its configuration, each failing check a
//! departure named with its reason (brief kernelline:
//! "kernel-hardening-checker as a budget").

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use atomos_recipe::BASE;
use atomos_recipe::Recipe;
use atomos_recipe::effective::Format;
use atomos_recipe::plan::{Step, plan};
use atomos_recipe::system::Build;
use atomos_recipe::value::Sha256;

const HERE: &str = env!("CARGO_MANIFEST_DIR");

/// What a group says when its fragment's lines take Linux's default on
/// purpose: a symbol a new series dropped or changed, stated again.
const DEFAULT_TAKEN: &str = "upstream's default taken";

/// What a group says when it leaves each line's reason to the line.
const OWN_REASONS: &str = "each symbol says its own reason";

/// The checks kernel-hardening-checker 0.6.17.1 passes on the line's
/// kernel, at least (Debian's configuration of 6.12.122, from which the
/// line's fragments were made, passed 141 of the same 250).
const PASSED_AT_LEAST: usize = 197;

/// Every check the line's kernel fails, by its option, with why: what a
/// decision keeps, what one build for every machine needs, what the
/// release keeps under another name, and what waits for a measurement or a
/// later row.
const DEPARTURES: [(&str, &str); 53] = [
    // What 7.3 keeps only as a transitional name of another symbol, which
    // the line sets, or keeps off for the reason given there.
    (
        "CONFIG_RANDOM_KMALLOC_CACHES",
        "transitional (mm/Kconfig:311@v7.3.11): KMALLOC_PARTITION_CACHES is set",
    ),
    (
        "CONFIG_CFI_CLANG",
        "transitional (arch/Kconfig:970@v7.3.11): CFI, off until OpenZFS has PR #19562",
    ),
    ("CONFIG_CFI_PERMISSIVE", "asked of CFI_CLANG, as above"),
    ("CONFIG_CFI_AUTO_DEFAULT", "asked of CFI_CLANG, as above"),
    // A compiler the line does not build the kernel with (D-20261224-0014:
    // Clang).
    (
        "CONFIG_GCC_PLUGIN_LATENT_ENTROPY",
        "a GCC plugin; the kernel is built by Clang",
    ),
    // Decided otherwise.
    (
        "CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY",
        "integrity (M24.13): confidentiality refuses kprobes, perf and tracefs \
         (include/linux/security.h:151-155@v7.3.11)",
    ),
    (
        "CONFIG_RANDSTRUCT_FULL",
        "its seed would be recoverable from the published binary (debianexit report, M24.13)",
    ),
    (
        "CONFIG_MODULE_SIG_ALL",
        "signed after the build, by the release's key (M24.14)",
    ),
    (
        "CONFIG_MODULE_SIG_FORCE",
        "set with the release's certificate (M24.14)",
    ),
    (
        "CONFIG_KFENCE_SAMPLE_INTERVAL",
        "the command line samples it (kfence.sample_interval)",
    ),
    (
        "CONFIG_BLK_DEV_WRITE_MOUNTED",
        "the command line refuses it (bdev_allow_write_mounted=0, REQ-PERIPHERAL-118)",
    ),
    (
        "CONFIG_WERROR",
        "a warning of a newer compiler would stop a security point release",
    ),
    // Waits for a measurement of its cost or its risk (M24.55).
    ("CONFIG_DEBUG_VIRTUAL", "its cost unmeasured (M24.55)"),
    ("CONFIG_PAGE_TABLE_CHECK", "its cost unmeasured (M24.55)"),
    (
        "CONFIG_PAGE_TABLE_CHECK_ENFORCED",
        "its cost unmeasured (M24.55)",
    ),
    (
        "CONFIG_UBSAN_BOUNDS",
        "unmeasured, with OpenZFS's module built by the same flags (M24.55)",
    ),
    ("CONFIG_UBSAN_LOCAL_BOUNDS", "as UBSAN_BOUNDS"),
    ("CONFIG_UBSAN_TRAP", "as UBSAN_BOUNDS"),
    ("CONFIG_UBSAN_SANITIZE_ALL", "as UBSAN_BOUNDS"),
    (
        "CONFIG_STATIC_USERMODEHELPER",
        "it routes the loading of modules too, which hot-plug needs (Q-064)",
    ),
    (
        "CONFIG_EFI_DISABLE_PCI_DMA",
        "unmeasured with docks that must work at boot",
    ),
    (
        "CONFIG_TRIM_UNUSED_KSYMS",
        "OpenZFS's module needs symbols nothing in the tree uses",
    ),
    // One kernel for every machine (D-20261223-0652: a development
    // environment on any image).
    (
        "CONFIG_USER_NS",
        "development environments and the build sandbox (D-20261223-0652)",
    ),
    (
        "CONFIG_USERFAULTFD",
        "a virtual machine's migration after copy (KVM, D-20261223-0652)",
    ),
    ("CONFIG_KSM", "virtual machines' shared pages (KVM)"),
    ("CONFIG_AIO", "QEMU and databases submit their writes by it"),
    // The frame trace reads the kernel's trace and sets its probes
    // (`atomos_frametrace::tracefs`), the acceptance tests read debugfs, on
    // a machine that runs this kernel.
    ("CONFIG_KPROBES", "the frame trace's probes"),
    ("CONFIG_KPROBE_EVENTS", "the frame trace's probes"),
    ("CONFIG_UPROBE_EVENTS", "with KPROBE_EVENTS"),
    ("CONFIG_FTRACE", "the frame trace"),
    ("CONFIG_GENERIC_TRACER", "the frame trace"),
    ("CONFIG_FUNCTION_TRACER", "with FTRACE"),
    ("CONFIG_STACK_TRACER", "with FTRACE"),
    ("CONFIG_HIST_TRIGGERS", "with FTRACE"),
    ("CONFIG_BLK_DEV_IO_TRACE", "with FTRACE"),
    (
        "CONFIG_DEBUG_FS",
        "the acceptance tests read DRM's state in it (atomos-cli graphics_device)",
    ),
    ("CONFIG_KALLSYMS", "the probes name functions by it"),
    // What the services and programs atomos ships use.
    (
        "CONFIG_BPF_SYSCALL",
        "systemd's walls and the XDP ingress (decision 0300)",
    ),
    ("CONFIG_MODULES", "hot-plug (Q-064)"),
    (
        "CONFIG_FB",
        "framebuffer drivers kept as built until 03-kernelcut judges them (D-20261227-1233)",
    ),
    ("CONFIG_VT", "the console"),
    ("CONFIG_INET_DIAG", "the sockets' listing by ss and systemd"),
    ("CONFIG_RSEQ", "the C library's restartable sequences"),
    (
        "CONFIG_COREDUMP",
        "the crash record of a program that failed",
    ),
    (
        "CONFIG_PROC_PAGE_MONITOR",
        "a process's memory as the monitor reads it",
    ),
    (
        "CONFIG_TLS",
        "TLS in the kernel, which OpenSSL may hand a socket to",
    ),
    (
        "CONFIG_MPTCP",
        "kept as built until 03-kernelcut judges it (D-20261227-1233)",
    ),
    (
        "CONFIG_CACHESTAT_SYSCALL",
        "kept as built until 03-kernelcut judges it (D-20261227-1233)",
    ),
    (
        "CONFIG_SMB_SERVER",
        "kept as built until 03-kernelcut judges it (D-20261227-1233)",
    ),
    (
        "CONFIG_STAGING",
        "drivers kept as built until 03-kernelcut judges them (D-20261227-1233)",
    ),
    (
        "CONFIG_X86_MSR",
        "kept as built until 03-kernelcut judges it (D-20261227-1233)",
    ),
    (
        "CONFIG_X86_CPUID",
        "kept as built until 03-kernelcut judges it (D-20261227-1233)",
    ),
    (
        "CONFIG_KCMP",
        "its own syscall (init/Kconfig:2020), kept when checkpoint/restore went: \
         not yet weighed (M24.13)",
    ),
];

/// A fixture kept from the build VM.
fn fixture(file: &str) -> String {
    std::fs::read_to_string(std::path::Path::new(HERE).join("tests/fixtures").join(file))
        .unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)))
}

/// One check of the checker's JSON report.
#[derive(serde::Deserialize)]
struct Check {
    option_name: String,
    #[serde(rename = "type")]
    kind: String,
    desired_val: String,
    #[serde(rename = "check_result")]
    verdict: String,
    #[serde(rename = "check_result_bool")]
    passed: bool,
}

/// Requirement: the line's kernel passes at least its budget of
/// kernel-hardening-checker's checks, and every check it fails is a
/// departure named with its reason -- a new failure fails here until it is
/// named, a departure mended fails here until it is struck (brief
/// kernelline: "kernel-hardening-checker as a budget"; the prototype's
/// 206/54 the target). Technique: budget over the checker's report of the
/// line's configuration golden, made on a build VM (2026-12-30; again
/// 2026-12-31, `SELinux` built, which made `LSM_MMAP_MIN_ADDR` the
/// configuration's again, roadmap M24.103; again on 2026-12-31 with IPE's
/// switches) from Linux 7.3.10's golden by kernel-hardening-checker
/// 0.6.17.1 (its release tarball, SHA-256
/// 2383e851b44fe74c9a5db32919b897af05f022e676e8d1184cc53594bb9b344c); the
/// same report, byte for byte, of 7.3.11's (2026-12-31, kernel7311), whose
/// golden differs only in the release its header names.
/// Oracle: the checker's own verdicts, each one that reads a single option said again of the
/// golden as the plan's hold step reads it -- so the report is the
/// golden's.
#[test]
fn the_line_s_kernel_meets_its_hardening_budget_and_names_each_departure() {
    let checks: Vec<Check> = atomos_json::from_str(&fixture("kernel/hardening.json"))
        .unwrap_or_else(|error| panic!("the report: {}", atomos_error::said(&error)));
    let golden = Format::Kconfig
        .read(&fixture(&format!(
            "effective/linux-{}.config",
            linux().version
        )))
        .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)));
    let line = |option: &str| {
        golden
            .entries
            .get(option.trim_start_matches("CONFIG_"))
            .and_then(|line| line.split_once('='))
            .map(|(_, value)| value.trim_matches('"').to_owned())
    };
    let mut agreed = 0;
    for check in checks.iter().filter(|check| check.kind == "kconfig") {
        // What a check of the option alone says, said again of the golden:
        // "OK", `OK: is not found`, its value as `FAIL: "v"`, or
        // `FAIL: is not found`; a check that reads another option too says
        // that option, and is left to the checker.
        let taken = line(&check.option_name);
        let unset = check.desired_val == "is not set";
        let said = check.verdict.as_str();
        let holds = match said {
            "OK" if unset => Some(taken.is_none()),
            "OK" => Some(taken.as_deref() == Some(check.desired_val.as_str())),
            "OK: is not found" | "FAIL: is not found" => Some(taken.is_none()),
            _ => said
                .strip_prefix("FAIL: \"")
                .and_then(|rest| rest.strip_suffix('"'))
                .map(|value| match taken.as_deref() {
                    Some(taken) => taken == value,
                    None => value == "is not set",
                }),
        };
        if let Some(holds) = holds {
            assert!(holds, "{}: {said} of {taken:?}", check.option_name);
            agreed += 1;
        }
    }
    assert_eq!(agreed, 233, "the report's checks of one option, read again");
    let passed = checks.iter().filter(|check| check.passed).count();
    assert!(
        passed >= PASSED_AT_LEAST,
        "{passed} of {} passed",
        checks.len()
    );
    let failed: BTreeMap<&str, &str> = checks
        .iter()
        .filter(|check| !check.passed)
        .map(|check| (check.option_name.as_str(), check.verdict.as_str()))
        .collect();
    let named: BTreeMap<&str, &str> = DEPARTURES.into_iter().collect();
    assert_eq!(
        failed.keys().collect::<Vec<_>>(),
        named.keys().collect::<Vec<_>>(),
        "each failed check is a named departure, and each departure a failed check"
    );
    assert!(named.values().all(|why| !why.is_empty()));
}

/// Requirement: the modules the tests load are built in the line's one
/// kernel tree and moved apart from what an image lays -- each below a
/// directory the recipe names as the tests' (`build.kernel.test_modules`),
/// none a device-role controller of hardware's -- so the owner's blocklist
/// B7 of the device role holds on every machine (roadmap M24.16, the
/// coordinator's ruling of 2026-12-23: one configuration; the review of
/// kernelline, finding 2, and the coordinator's ruling on it). Technique:
/// golden, the modules the build of the line's configuration installed
/// (`kernel/modules.txt`, every module below `/usr/lib/modules/7.3.10`
/// before the move, 2026-12-30; the same list of 7.3.11's build,
/// 2026-12-31), against the recipe. Oracle: the modules'
/// own names, as `modules_install` lays them, and B7's list (D-20261222-2254:
/// no gadget's controller).
#[test]
fn the_tests_modules_are_built_and_moved_apart_from_the_image_s() {
    let linux = linux();
    let Build::Kernel(kernel) = &linux.build else {
        panic!("the line's kernel builds as one: {:?}", linux.build);
    };
    let apart: Vec<String> = kernel
        .test_modules()
        .iter()
        .map(|path| format!("kernel/{path}/"))
        .collect();
    let moved = |module: &str| apart.iter().any(|path| module.starts_with(path.as_str()));
    let modules = fixture("kernel/modules.txt");
    let named = |name: &str| {
        let file = format!("{name}.ko.zst");
        modules
            .lines()
            .filter(|module| module.rsplit('/').next() == Some(file.as_str()))
            .collect::<Vec<_>>()
    };
    for name in ["vkms", "libcomposite", "usb_f_uvc", "dummy_hcd"] {
        let built = named(name);
        assert_eq!(built.len(), 1, "{name}: {built:?}");
        assert!(
            moved(built[0]),
            "{name} stays with the image's: {}",
            built[0]
        );
    }
    // Each directory named holds the tests' modules; of controllers only
    // the software one and the core it needs are built.
    let tests: Vec<&str> = modules.lines().filter(|module| moved(module)).collect();
    for path in &apart {
        assert!(
            tests.iter().any(|module| module.starts_with(path.as_str())),
            "{path}"
        );
    }
    let controllers: Vec<&str> = tests
        .iter()
        .copied()
        .filter(|module| module.starts_with("kernel/drivers/usb/gadget/udc/"))
        .collect();
    assert_eq!(
        controllers,
        [
            "kernel/drivers/usb/gadget/udc/dummy_hcd.ko.zst",
            "kernel/drivers/usb/gadget/udc/udc-core.ko.zst"
        ]
    );
    // Every other module stays, as the shipped kernel loads it: 25 move,
    // 3929 stay.
    assert!(!moved("kernel/fs/ext4/ext4.ko.zst"));
    assert_eq!(tests.len(), 25);
    assert_eq!(modules.lines().count() - tests.len(), 3929);
}

/// The line's kernel recipe.
fn linux() -> Recipe {
    atomos_base_line::recipes()
        .expect("the line's recipes")
        .into_iter()
        .find(|recipe| recipe.name.as_str() == "linux")
        .expect("the line's kernel")
}

/// A line of the kernel's configuration a fragment or a switch states.
#[derive(Debug, Clone)]
struct Statement {
    /// Its symbol, without `CONFIG_`.
    symbol: String,
    /// The line, as Kconfig writes it.
    line: String,
    /// Whether a switch states it, not a fragment.
    switch: bool,
    /// Whether its fragment's group says it takes Linux's default.
    default_taken: bool,
}

/// The symbol a line of a `.config` states, set or not set.
fn symbol(line: &str) -> Option<&str> {
    match line.strip_prefix("CONFIG_") {
        Some(rest) => rest.split_once('=').map(|(symbol, _)| symbol),
        None => line.strip_prefix("# CONFIG_")?.strip_suffix(" is not set"),
    }
}

/// The symbol a fragment's note gives its reason for: `# SYMBOL: why`.
fn noted(line: &str) -> Option<&str> {
    let (symbol, why) = line.strip_prefix("# ")?.split_once(": ")?;
    // Kconfig's own symbols, some of a small letter (`FONT_8x8`).
    let named = !symbol.is_empty()
        && (symbol.bytes()).all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    (named && !why.trim().is_empty()).then_some(symbol)
}

/// A fragment's group as far as it is read: its header, whether it goes
/// on, and the symbols noted since.
struct Group {
    header: String,
    open: bool,
    notes: BTreeSet<String>,
}

impl Group {
    /// What the header says after its title, `Title (directory): reason`.
    fn reason(&self) -> &str {
        self.header
            .split_once(": ")
            .map_or("", |(_, reason)| reason.trim())
    }
}

/// Every statement of the fragment `file`, each under a group that says
/// why: a `## Title (directory): reason` header, which goes on in the
/// `# ` lines after it; a group that leaves the reason to its lines has a
/// `# SYMBOL: reason` note above each.
///
/// # Errors
///
/// A line under no group, a group without a reason, a line its group
/// leaves unexplained, each by the fragment and the line.
fn statements(file: &str, text: &str) -> Result<Vec<Statement>, String> {
    let mut group: Option<Group> = None;
    let mut stated = Vec::new();
    for line in text.lines() {
        if let Some(header) = line.strip_prefix("## ") {
            group = Some(Group {
                header: header.trim().to_owned(),
                open: true,
                notes: BTreeSet::new(),
            });
        } else if let Some(symbol) = symbol(line) {
            let Some(group) = group.as_mut() else {
                return Err(format!("{file}: {line} stands under no group"));
            };
            group.open = false;
            if group.reason().is_empty() {
                return Err(format!(
                    "{file}: the group {:?} says no reason",
                    group.header
                ));
            }
            if group.reason().ends_with(OWN_REASONS) && !group.notes.contains(symbol) {
                return Err(format!("{file}: {line} gives no reason, as its group asks"));
            }
            stated.push(Statement {
                symbol: symbol.to_owned(),
                line: line.to_owned(),
                switch: false,
                default_taken: group.reason().contains(DEFAULT_TAKEN),
            });
        } else if let Some(group) = group.as_mut() {
            match (noted(line), line.strip_prefix("# ")) {
                (Some(symbol), _) => {
                    group.open = false;
                    group.notes.insert(symbol.to_owned());
                }
                (None, Some(more)) if group.open => {
                    group.header.push(' ');
                    group.header.push_str(more.trim());
                }
                (None, Some(_)) => {}
                (None, None) => group.open = false,
            }
        }
    }
    Ok(stated)
}

/// What the line's kernel states: its fragments' lines, in their order,
/// then its switches' as its plan writes them into `.config`.
fn stated(linux: &Recipe) -> Vec<Statement> {
    let Build::Kernel(kernel) = &linux.build else {
        panic!("the line's kernel builds as one: {:?}", linux.build);
    };
    let texts = atomos_base_line::fragments(&Path::new(HERE).join("data"), linux)
        .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
    let mut stated = Vec::new();
    for (fragment, bytes) in kernel.fragments().iter().zip(texts) {
        let text = String::from_utf8(bytes).expect("a fragment is text");
        stated.extend(
            statements(fragment.file.as_str(), &text).unwrap_or_else(|why| panic!("{why}")),
        );
    }
    let planned = plan(linux, &BASE);
    let lines = (planned.steps.iter())
        .find_map(|step| match step {
            Step::Configure { lines, .. } => Some(lines),
            _ => None,
        })
        .expect("the kernel's configuration step");
    for line in lines {
        stated.push(Statement {
            symbol: symbol(line).expect("a switch's line").to_owned(),
            line: line.clone(),
            switch: true,
            default_taken: false,
        });
    }
    stated
}

/// Each line of Kconfig's departures from Linux's defaults (`make
/// savedefconfig`) that nothing states as it is.
fn unstated<'a>(departures: &'a str, stated: &[Statement]) -> Vec<&'a str> {
    let lines: BTreeSet<&str> = stated.iter().map(|stated| stated.line.as_str()).collect();
    (departures.lines())
        .filter(|line| !line.is_empty() && !lines.contains(line))
        .collect()
}

/// Each fragment's line that is no departure from Linux's default, unless
/// its group takes the default on purpose.
fn undeparting<'a>(departures: &str, stated: &'a [Statement]) -> Vec<&'a str> {
    let lines: BTreeSet<&str> = departures.lines().collect();
    (stated.iter())
        .filter(|stated| !stated.switch && !stated.default_taken)
        .map(|stated| stated.line.as_str())
        .filter(|line| !lines.contains(line))
        .collect()
}

/// Whether `record`, the line beside a record Kconfig made of the golden
/// (`<sha256>  effective/linux-<version>.config`, as `sha256sum` writes
/// it), names `golden` as it is: a golden made again asks its records again.
fn made_of(record: &str, golden: &str, version: &str) -> bool {
    record
        == format!(
            "{}  effective/linux-{version}.config\n",
            Sha256::of(golden.as_bytes())
        )
}

/// Each symbol stated more than once.
fn twice(stated: &[Statement]) -> Vec<&str> {
    let mut seen = BTreeSet::new();
    (stated.iter())
        .map(|stated| stated.symbol.as_str())
        .filter(|symbol| !seen.insert(*symbol))
        .collect()
}

/// The symbols a `.config` sets, to any value, with their lines.
fn set(text: &str) -> BTreeMap<&str, &str> {
    (text.lines())
        .filter(|line| line.starts_with("CONFIG_"))
        .filter_map(|line| symbol(line).map(|symbol| (symbol, line)))
        .collect()
}

/// Each fragment's line the resolved configuration does not keep as
/// written: what a series dropped or changed, until it is stated again. A
/// line of a group that takes upstream's default, `# CONFIG_X is not set`,
/// is kept where the resolution sets X to nothing, as Kconfig shows a
/// symbol whose parent is off not at all.
fn dropped<'a>(resolved: &str, stated: &'a [Statement]) -> Vec<&'a str> {
    let lines: BTreeSet<&str> = resolved.lines().collect();
    let set = set(resolved);
    (stated.iter())
        .filter(|stated| !stated.switch)
        .filter(|stated| {
            let off = stated.default_taken && !stated.line.starts_with("CONFIG_");
            let kept = lines.contains(stated.line.as_str())
                || (off && !set.contains_key(stated.symbol.as_str()));
            !kept
        })
        .map(|stated| stated.line.as_str())
        .collect()
}

/// Each line of the resolution before (`previous`) that turned on a
/// symbol, `y` or `m`, which `resolved` leaves off or no longer has, and
/// that nothing states: what a change of series, or of the line's own
/// switches, turned off unseen.
fn fallen<'a>(previous: &'a str, resolved: &str, stated: &[Statement]) -> Vec<&'a str> {
    let symbols: BTreeSet<&str> = stated.iter().map(|stated| stated.symbol.as_str()).collect();
    let on = |line: &str| line.ends_with("=y") || line.ends_with("=m");
    let now = set(resolved);
    (set(previous).into_iter())
        .filter(|(_, line)| on(line))
        .filter(|(symbol, _)| !now.get(symbol).is_some_and(|line| on(line)))
        .filter(|(symbol, _)| !symbols.contains(symbol))
        .map(|(_, line)| line)
        .collect()
}

/// Each line `make listnewconfig` gives whose symbol nothing states: a
/// series' new symbol, until it is stated.
fn unanswered<'a>(new: &'a str, stated: &[Statement]) -> Vec<&'a str> {
    let symbols: BTreeSet<&str> = stated.iter().map(|stated| stated.symbol.as_str()).collect();
    (new.lines())
        .filter(|line| !line.is_empty())
        .filter(|line| symbol(line).is_none_or(|symbol| !symbols.contains(symbol)))
        .collect()
}

/// Verifies: REQ-BUILD-789. Technique: exhaustive, fault-injection. Oracle:
/// reference.
///
/// The line's kernel departs from Linux's defaults only where one of its
/// fragments or switches states it, each once, and a fragment states
/// nothing but departures: every line Kconfig's `make savedefconfig`
/// wrote of the resolved configuration on a build VM (2026-12-30, Linux
/// 7.3.10; made again 2026-12-31 with `SELinux`'s switches, roadmap
/// M24.103, and with IPE's; on Linux 7.3.11 the same, byte for byte,
/// 2026-12-31, `kernel/defconfig-7.3.11`, roadmap M24.112) is a
/// statement, every fragment's line is one of them, and each stands
/// under a group that says why (brief kernelownconfig, item 2a). A
/// departure nothing states, a symbol stated twice, a line under no
/// group or without the reason its group leaves to it, are each refused
/// by name.
#[test]
fn the_kernel_departs_from_linux_s_defaults_only_where_it_states_it() {
    let linux = linux();
    let stated = stated(&linux);
    let departures = fixture(&format!("kernel/defconfig-{}", linux.version));
    // Made of the golden as it is (the review of kernelownconfig, finding
    // 6): a golden made again with new switches is refused until its
    // departures are made again with it.
    let golden = fixture(&format!("effective/linux-{}.config", linux.version));
    let of = fixture(&format!("kernel/defconfig-{}.sha256", linux.version));
    let version = linux.version.as_str();
    assert!(made_of(&of, &golden, version), "{of}");
    assert!(!made_of(
        &of,
        &format!("{golden}CONFIG_NEW_THING=y\n"),
        version
    ));
    assert_eq!(departures.lines().count(), 3448);
    assert_eq!(unstated(&departures, &stated), Vec::<&str>::new());
    assert_eq!(undeparting(&departures, &stated), Vec::<&str>::new());
    assert_eq!(twice(&stated), Vec::<&str>::new());
    assert_eq!(stated.iter().filter(|stated| !stated.switch).count(), 3369);

    // A departure nothing states is refused, a fragment's line that is no
    // departure, and a symbol stated twice.
    let more = format!("{departures}CONFIG_UNSTATED_THING=y\n");
    assert_eq!(unstated(&more, &stated), ["CONFIG_UNSTATED_THING=y"]);
    let defaulted = statements("a.config", "## The machine (arch/x86): why\nCONFIG_SMP=y\n")
        .expect("a group with its reason");
    assert_eq!(undeparting("", &defaulted), ["CONFIG_SMP=y"]);
    let smp = (stated.iter())
        .find(|stated| stated.line == "CONFIG_SMP=y")
        .expect("SMP stated")
        .clone();
    let doubled: Vec<Statement> = stated.iter().cloned().chain([smp]).collect();
    assert_eq!(twice(&doubled), ["SMP"]);

    // A fragment's line stands under a group with its reason.
    let lines = |text: &str| {
        statements("a.config", text).map(|stated| {
            stated
                .into_iter()
                .map(|stated| stated.line)
                .collect::<Vec<_>>()
        })
    };
    assert_eq!(
        lines("CONFIG_SMP=y\n"),
        Err("a.config: CONFIG_SMP=y stands under no group".to_owned())
    );
    assert_eq!(
        lines("## The machine (arch/x86):\nCONFIG_SMP=y\n"),
        Err("a.config: the group \"The machine (arch/x86):\" says no reason".to_owned())
    );
    let own = "## The machine (arch/x86): an x86-64 PC;\n# each symbol says its own reason\n";
    assert_eq!(
        lines(&format!("{own}CONFIG_SMP=y\n")),
        Err("a.config: CONFIG_SMP=y gives no reason, as its group asks".to_owned())
    );
    assert_eq!(
        lines(&format!(
            "{own}# SMP: many processors\nCONFIG_SMP=y\n\n# a word\n"
        )),
        Ok(vec!["CONFIG_SMP=y".to_owned()])
    );
}

/// Verifies: REQ-BUILD-790. Technique: exhaustive, fault-injection. Oracle:
/// reference.
///
/// At a change of series nothing changes unstated: every fragment's line
/// is a line of the resolved configuration
/// (`effective/linux-<version>`); every symbol the resolution before had
/// on, `y` or `m` (`kernel/previous.config`, the golden this one
/// replaced), and has off or no longer has, is stated; and every symbol
/// `make listnewconfig` names of that resolution on the new release
/// (`kernel/listnewconfig-<version>.txt`, made on a build VM,
/// 2026-12-30: none at 7.3.10; 2026-12-31: none at 7.3.11) is stated --
/// each as a value set, or under a group that says upstream's default is
/// taken (brief kernelownconfig, item 2b; the coordinator's ruling of
/// 2026-12-31 on the review's finding 3). A line the resolution drops, a
/// symbol turned off unstated and a new one nothing states are each
/// refused by name; the switches are held by the plan's hold step
/// (tests/effective.rs). A lane that makes the golden again lays the one
/// it replaces as `kernel/previous.config`.
#[test]
fn a_series_change_is_refused_until_each_new_and_dropped_symbol_is_stated() {
    let linux = linux();
    let stated = stated(&linux);
    let resolved = fixture(&format!("effective/linux-{}.config", linux.version));
    assert_eq!(dropped(&resolved, &stated), Vec::<&str>::new());
    let new = fixture(&format!("kernel/listnewconfig-{}.txt", linux.version));
    assert_eq!(unanswered(&new, &stated), Vec::<&str>::new());
    let previous = fixture("kernel/previous.config");
    assert_eq!(fallen(&previous, &resolved, &stated), Vec::<&str>::new());
    // The resolution before had them on, and states them off now.
    for symbol in [
        "ACORN_PARTITION",
        "IMA_APPRAISE",
        "EVM_ATTR_FSUUID",
        "GENKSYMS",
    ] {
        assert!(set(&previous).contains_key(symbol), "{symbol}");
        assert!(!set(&resolved).contains_key(symbol), "{symbol}");
    }

    // A line the resolution drops is refused, a default it turned off
    // unstated, and a new symbol unstated.
    let without = resolved.replace("\nCONFIG_SMP=y\n", "\n");
    assert_ne!(without, resolved);
    assert_eq!(dropped(&without, &stated), ["CONFIG_SMP=y"]);
    let console = resolved.replace(
        "\nCONFIG_VT_CONSOLE=y\n",
        "\n# CONFIG_VT_CONSOLE is not set\n",
    );
    assert_ne!(console, resolved);
    assert_eq!(
        fallen(&resolved, &console, &stated),
        ["CONFIG_VT_CONSOLE=y"]
    );
    assert_eq!(
        fallen(
            &resolved,
            &resolved.replace("\nCONFIG_VT_CONSOLE=y\n", "\n"),
            &stated
        ),
        ["CONFIG_VT_CONSOLE=y"]
    );
    // One turned on at last is not stated in a group that takes the
    // default, as a set line under it would be.
    let on = resolved.replace(
        "\n# CONFIG_ENCRYPTED_KEYS is not set\n",
        "\nCONFIG_ENCRYPTED_KEYS=y\n",
    );
    assert_ne!(on, resolved);
    assert_eq!(
        dropped(&on, &stated),
        ["# CONFIG_ENCRYPTED_KEYS is not set"]
    );
    assert_eq!(
        unanswered("CONFIG_NEW_THING=y\nCONFIG_SMP=y\n", &stated),
        ["CONFIG_NEW_THING=y"]
    );
    // Stated as upstream's default taken, the new symbol is no departure
    // the fragments may not state.
    let taken = statements(
        "a.config",
        "## A new series (init): upstream's default taken\nCONFIG_NEW_THING=y\n",
    )
    .expect("a group with its reason");
    assert!(taken.iter().all(|stated| stated.default_taken));
    assert_eq!(undeparting("", &taken), Vec::<&str>::new());
    let answered: Vec<Statement> = stated.iter().cloned().chain(taken).collect();
    assert_eq!(
        unanswered("CONFIG_NEW_THING=y\n", &answered),
        Vec::<&str>::new()
    );
}

/// Verifies: REQ-BUILD-791. Technique: exhaustive. Oracle: reference.
///
/// Debian's answers judged as atomos's own (brief kernelownconfig, item
/// 3), read from the resolved configuration: of the partition tables only
/// a PC's two, MBR and GPT (every parser of
/// `block/partitions/Kconfig@v7.3.11`); a panicked machine restarts after
/// ten seconds; no IMA, EVM, Xen guest of KVM or SGX; and the rest of the
/// item's switches as taken.
#[test]
fn the_kernel_reads_a_pc_s_partition_tables_and_measures_by_no_ima() {
    let linux = linux();
    let text = fixture(&format!("effective/linux-{}.config", linux.version));
    let resolved = Format::Kconfig
        .read(&text)
        .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)));
    let line = |symbol: &str| resolved.entries.get(symbol).map(String::as_str);
    let parsers = [
        "ACORN_PARTITION",
        "AIX_PARTITION",
        "OSF_PARTITION",
        "AMIGA_PARTITION",
        "ATARI_PARTITION",
        "IBM_PARTITION",
        "MAC_PARTITION",
        "MSDOS_PARTITION",
        "BSD_DISKLABEL",
        "MINIX_SUBPARTITION",
        "SOLARIS_X86_PARTITION",
        "UNIXWARE_DISKLABEL",
        "LDM_PARTITION",
        "SGI_PARTITION",
        "ULTRIX_PARTITION",
        "SUN_PARTITION",
        "KARMA_PARTITION",
        "EFI_PARTITION",
        "SYSV68_PARTITION",
        "CMDLINE_PARTITION",
        "OF_PARTITION",
    ];
    let read: Vec<&str> = parsers
        .into_iter()
        .filter(|parser| line(parser).is_some())
        .collect();
    assert_eq!(read, ["MSDOS_PARTITION", "EFI_PARTITION"]);
    for (symbol, taken) in [
        ("MSDOS_PARTITION", "CONFIG_MSDOS_PARTITION=y"),
        ("EFI_PARTITION", "CONFIG_EFI_PARTITION=y"),
        ("PANIC_TIMEOUT", "CONFIG_PANIC_TIMEOUT=10"),
        (
            "FW_LOADER_COMPRESS_ZSTD",
            "CONFIG_FW_LOADER_COMPRESS_ZSTD=y",
        ),
        (
            "DEBUG_INFO_COMPRESSED_ZSTD",
            "CONFIG_DEBUG_INFO_COMPRESSED_ZSTD=y",
        ),
        ("LEGACY_VSYSCALL_NONE", "CONFIG_LEGACY_VSYSCALL_NONE=y"),
        (
            "DEFAULT_MMAP_MIN_ADDR",
            "CONFIG_DEFAULT_MMAP_MIN_ADDR=65536",
        ),
        ("RCU_LAZY", "CONFIG_RCU_LAZY=y"),
        ("DEFAULT_NET_SCH", "CONFIG_DEFAULT_NET_SCH=\"fq_codel\""),
        ("PSI", "CONFIG_PSI=y"),
        ("SCHED_AUTOGROUP", "CONFIG_SCHED_AUTOGROUP=y"),
        ("LRU_GEN_ENABLED", "CONFIG_LRU_GEN_ENABLED=y"),
        ("NR_CPUS", "CONFIG_NR_CPUS=512"),
        ("DEBUG_FS_ALLOW_NONE", "CONFIG_DEBUG_FS_ALLOW_NONE=y"),
        ("TCG_TPM", "CONFIG_TCG_TPM=y"),
    ] {
        assert_eq!(line(symbol), Some(taken), "{symbol}");
    }
    // Resolved to n: Kconfig writes each that its menu shows as not set.
    let written: BTreeSet<&str> = text.lines().collect();
    for symbol in [
        "PARTITION_ADVANCED",
        "IMA",
        "EVM",
        "KVM_XEN",
        "X86_SGX",
        "MODVERSIONS",
        "RD_GZIP",
        "RD_BZIP2",
        "RD_LZMA",
        "RD_XZ",
        "RD_LZO",
        "RD_LZ4",
        "RD_ZSTD",
        "FW_LOADER_COMPRESS_XZ",
        "ZSWAP",
        "SGETMASK_SYSCALL",
        "SYSFS_SYSCALL",
        "X86_VSYSCALL_EMULATION",
        "MAXSMP",
    ] {
        let off = format!("# CONFIG_{symbol} is not set");
        assert!(written.contains(off.as_str()), "{off}");
        assert_eq!(line(symbol), None, "{symbol}");
    }
    // And the two whose parent is off, which Kconfig no longer shows: no
    // entry, as Kconfig reads it.
    for symbol in ["IMA_ARCH_POLICY", "X86_SGX_KVM"] {
        assert_eq!(line(symbol), None, "{symbol}");
    }
}
