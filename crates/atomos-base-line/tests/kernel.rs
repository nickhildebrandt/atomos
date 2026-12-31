// SPDX-License-Identifier: Apache-2.0

//! The line's kernel held to kernel-hardening-checker's budget: what the
//! checker finds of its configuration, each failing check a departure
//! named with its reason (brief kernelline: "kernel-hardening-checker as a
//! budget").

use std::collections::BTreeMap;

use atomos_recipe::effective::Format;
use atomos_recipe::system::Build;

const HERE: &str = env!("CARGO_MANIFEST_DIR");

/// The checks kernel-hardening-checker 0.6.17.1 passes on the line's
/// kernel, at least: Debian's configuration of 6.12.122, from which the
/// line's starts, passes 141 of the same 250.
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
    (
        "CONFIG_BLK_DEV_WRITE_MOUNTED",
        "unmeasured with the tools that write to a mounted disk",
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
        "Debian's framebuffer drivers, not yet cut (M24.13's driver cut)",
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
        "Debian's, not yet reviewed (M24.13's driver cut)",
    ),
    (
        "CONFIG_CACHESTAT_SYSCALL",
        "Debian's, not yet reviewed (M24.13's driver cut)",
    ),
    (
        "CONFIG_SMB_SERVER",
        "Debian's, not yet reviewed (M24.13's driver cut)",
    ),
    (
        "CONFIG_STAGING",
        "Debian's drivers, not yet cut (M24.13's driver cut)",
    ),
    (
        "CONFIG_X86_MSR",
        "Debian's, not yet reviewed (M24.13's driver cut)",
    ),
    (
        "CONFIG_X86_CPUID",
        "Debian's, not yet reviewed (M24.13's driver cut)",
    ),
    (
        "CONFIG_KCMP",
        "Debian's own syscall (init/Kconfig:2020), kept when checkpoint/restore went: \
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
/// line's configuration golden, made on a build VM (2026-12-26; again
/// 2026-12-30, `SELinux` built, which made `LSM_MMAP_MIN_ADDR` the
/// configuration's again, roadmap M24.103; again on 2026-12-30 from the
/// golden with IPE, where only `CONFIG_LSM`'s quoted value changed) from
/// Linux 7.3.10's golden by kernel-hardening-checker 0.6.17.1 (its
/// release tarball, SHA-256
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
        .read(&fixture("effective/linux-7.3.11.config"))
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
    assert_eq!(agreed, 232, "the report's checks of one option, read again");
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
/// golden, the modules the fifth evidence build installed
/// (`kernel/modules.txt`, every module below `/usr/lib/modules/7.3.10`
/// before the move, 2026-12-26; the same list of 7.3.11's build,
/// 2026-12-31), against the recipe. Oracle: the modules'
/// own names, as `modules_install` lays them, and B7's list (D-20261222-2254:
/// no gadget's controller).
#[test]
fn the_tests_modules_are_built_and_moved_apart_from_the_image_s() {
    let linux = atomos_base_line::recipes()
        .expect("the line's recipes")
        .into_iter()
        .find(|recipe| recipe.name.as_str() == "linux")
        .expect("the line's kernel");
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
    // 3921 stay.
    assert!(!moved("kernel/fs/ext4/ext4.ko.zst"));
    assert_eq!(tests.len(), 25);
    assert_eq!(modules.lines().count() - tests.len(), 3921);
}
