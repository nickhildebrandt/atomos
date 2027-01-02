// SPDX-License-Identifier: Apache-2.0

//! The kernel's command line, claimed rather than assumed: that the running
//! kernel took each word of the image's, asked of what it reports, and that
//! no later word on the line took one back (decision 0102).

use super::{
    A_32_BIT_PROGRAM, Breaker, Check, Expectation, Level, Origin, Outcome, PtraceScope, Why,
    kernel_command_line, of_the_scope, reports,
};
use crate::schema::Config;

/// Where every machine's ESP is mounted (`atomos_image_names::ESP`, as the
/// updates' claims name it): a file system of a block device's that is
/// mounted on every atomos machine, from the initramfs on.
const ESP: &str = "/efi";

/// Whether the running kernel took each word of [`kernel_command_line`]
/// beyond the two [`modules`](super::modules) asks: asked of what it
/// reports, what it said as it booted or what it does -- never of
/// `/proc/cmdline` alone, which holds a word the kernel did not understand
/// as faithfully as one it did. And, of `/proc/cmdline`, that each word is
/// the last of its name there ([`LAST_ON_THE_LINE`], decision 0102), the
/// word the ptrace scope of `config` decides among them.
pub(super) fn command_line(config: &Config) -> Vec<Expectation> {
    let said = |start: &str, needle: &str| Check::CommandOutputContains {
        argv: vec![
            "journalctl".to_owned(),
            "--dmesg".to_owned(),
            "--boot".to_owned(),
            "--output=cat".to_owned(),
            format!("--grep=^{start}"),
        ],
        needle: needle.to_owned(),
    };
    let mut out = vec![
        kernel_claim(
            "init_on_alloc",
            Level::Two,
            said("mem auto-init: ", "heap alloc:on"),
        ),
        kernel_claim(
            "init_on_free",
            Level::Two,
            said("mem auto-init: ", "heap free:on"),
        ),
        // A cache merged into another is a link in the slab directory to the
        // one it was merged into: 124 of them on Debian's kernel as it boots.
        kernel_claim(
            "slab_nomerge",
            Level::Three,
            Check::CommandOutputExcludes {
                argv: vec![
                    "find".to_owned(),
                    "/sys/kernel/slab".to_owned(),
                    "-maxdepth".to_owned(),
                    "1".to_owned(),
                    "-type".to_owned(),
                    "l".to_owned(),
                ],
                needle: "/sys/kernel/slab/".to_owned(),
            },
        ),
        kernel_claim(
            "page_alloc_shuffle",
            Level::Two,
            reports("/sys/module/page_alloc/parameters/shuffle", "Y"),
        ),
        kernel_claim(
            "vsyscall",
            Level::Three,
            Check::CommandOutputExcludes {
                argv: vec!["cat".to_owned(), "/proc/self/maps".to_owned()],
                needle: "[vsyscall]".to_owned(),
            },
        ),
        kernel_claim(
            "iommu_translated",
            Level::Two,
            said("iommu: Default domain type: ", "Translated"),
        ),
        kernel_claim(
            "iommu_strict",
            Level::Two,
            said("iommu: DMA domain TLB invalidation policy: ", "strict mode"),
        ),
        devices_translated(),
        proc_mem(config),
    ];
    out.push(ia32());
    out.push(written_beneath());
    out.push(the_line_as_a_whole(PtraceScope::of(config)));
    out.extend(kfence());
    out
}

/// That nobody but a process's own tracer forces a write through its
/// memory file, `/proc/<pid>/mem`, into what it mapped read-only -- the
/// word of `proc_mem.force_override` the ptrace scope decides
/// ([`PtraceScope::forced_writes`], measurement 0063's amendment of
/// 2026-12-30), placed where the scope was decided.
///
/// `dd` writes one byte through its shell's memory file into the first page
/// the shell mapped read-only -- its program's header -- which only a
/// forced write reaches. The kernel refuses it as an I/O error under both
/// words, as `dd` does not trace its shell; Debian's own kernel lets it
/// through. What only `ptrace` allows, a tracer's write, needs a tracer,
/// which an image does not carry: the QEMU test of the desktop session's
/// debugger proves it, and the claim of the line as a whole
/// ([`the_line_as_a_whole`]) asks that the scope's own word is the one the
/// kernel was given.
fn proc_mem(config: &Config) -> Expectation {
    Expectation {
        origin: of_the_scope(config),
        ..kernel_claim(
            "proc_mem",
            Level::Three,
            Check::CommandOutputContains {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    "line=$(grep -m1 ' r--p ' /proc/$$/maps) && printf '\\0' | LC_ALL=C dd \
                     of=/proc/$$/mem bs=1 seek=$((0x${line%%-*})) conv=notrunc status=none 2>&1"
                        .to_owned(),
                ],
                needle: "Input/output error".to_owned(),
            },
        )
    }
}

/// The claim `hardening:kernel/<facet>` that the running kernel took a word
/// of its command line, asked by `check` at `level`: unbreakable, as only
/// another boot changes what it read as it booted.
fn kernel_claim(facet: &str, level: Level, check: Check) -> Expectation {
    Expectation {
        breaker: Breaker::Unbreakable(
            Why::SetAtStart,
            "a word of the kernel's command line, read once as it boots: only another boot \
             changes it",
        ),
        id: format!("hardening:kernel/{facet}"),
        level,
        origin: Origin::defaulted("hardening"),
        check,
    }
}

/// That the IOMMU translates every device of the machine, strictly
/// ([`Check::DevicesTranslated`]): what `iommu.passthrough=0`,
/// `iommu.strict=1` and `intel_iommu=on` are
/// for, asked of the kernel's groups -- Intel's integrated GPU among them,
/// which the first two leave untranslated. No breaker runs: the machines of
/// `atomos test` have no IOMMU, and on hardware the one way to break it --
/// writing `identity` to a group's `type` (`iommu_group_store_type`, Linux
/// 6.12) -- takes a group no driver holds. So the claim is shown able to
/// fail elsewhere: by the test daemon's tests, over the groups the
/// kernel made on the test laptop without `intel_iommu=on` and on QEMU's
/// machine with and without the image's line (measurement 0536), and by
/// atomos-testkit's QEMU test, which boots the line and a line that lets
/// every device through and reads the groups each made.
fn devices_translated() -> Expectation {
    Expectation {
        breaker: Breaker::Unbreakable(
            Why::Elsewhere,
            "the machines of `atomos test` have no IOMMU, and on hardware a group's domain is \
             written to `identity` only where no driver holds the group; the judgement is shown \
             able to fail by the test daemon's tests over the groups the kernel made, and the \
             kernel's groups by atomos-testkit's QEMU test of a line that lets every device \
             through",
        ),
        ..kernel_claim("devices_translated", Level::Three, Check::DevicesTranslated)
    }
}

/// KFENCE's two words: its sample taken while the processor is awake
/// anyway, which only another boot changes; and its interval, the one word
/// a running machine can change -- sampling stopped, and started again.
fn kfence() -> [Expectation; 2] {
    let interval = "/sys/module/kfence/parameters/sample_interval";
    [
        kernel_claim(
            "kfence_deferrable",
            Level::Two,
            reports("/sys/module/kfence/parameters/deferrable", "Y"),
        ),
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!("echo 0 > {interval}"),
                mends: format!("echo {KFENCE_INTERVAL} > {interval}"),
                outcome: Outcome::Otherwise,
            },
            ..kernel_claim("kfence", Level::Two, reports(interval, KFENCE_INTERVAL))
        },
    ]
}

/// That each word of [`kernel_command_line`] of the scope `ptrace` is the
/// last of its name on `/proc/cmdline` ([`LAST_ON_THE_LINE`], decision
/// 0102).
///
/// Verifies: STD-SEC-37, class P. That the running line is the image's own,
/// whole, is `atomos-init`'s to hold, which stops a boot whose line departs
/// from the copy the signed UKI carries (decision 0102), and the QEMU tests'
/// of `atomos-testkit` that boot a UKI under Secure Boot and read the line
/// back.
fn the_line_as_a_whole(ptrace: PtraceScope) -> Expectation {
    Expectation {
        breaker: Breaker::Unbreakable(
            Why::SetAtStart,
            "a word of the kernel's command line, read once as it boots: only another boot \
             changes it",
        ),
        id: "hardening:kernel/command_line".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: ["sh", "-c", LAST_ON_THE_LINE, "/proc/cmdline"]
                .into_iter()
                .chain(kernel_command_line(ptrace))
                .map(str::to_owned)
                .collect(),
        },
    }
}

/// That the kernel runs no 32-bit program (`ia32_emulation=0`, Q-267): one,
/// written to a filesystem of the claim's own -- every one the machine has
/// to write to is `noexec` -- and started by bash, which says the kernel's
/// refusal as it is rather than run the file as a script, in a language
/// every machine reads the same.
fn ia32() -> Expectation {
    Expectation {
        breaker: Breaker::Unbreakable(
            Why::SetAtStart,
            "a word of the kernel's command line, read once as it boots: only another boot \
             changes it",
        ),
        id: "hardening:kernel/ia32".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandOutputContains {
            argv: [
                "env",
                "LC_ALL=C",
                "unshare",
                "--mount",
                "bash",
                "-c",
                "exec 2>&1; mount -t tmpfs -o size=1m,mode=0700 atomos-ia32 /mnt || exit; \
                 printf \"$0\" > /mnt/i386 && chmod 700 /mnt/i386 && /mnt/i386; echo \"exit $?\"",
                A_32_BIT_PROGRAM,
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "Exec format error".to_owned(),
        },
    }
}

/// That no program opens a mounted file system's own device to write it
/// beneath its driver (`bdev_allow_write_mounted=0`, REQ-PERIPHERAL-118):
/// the device the ESP is mounted from, which every machine mounts, opened to
/// be written by `sh`'s redirection, which writes nothing even where it is
/// let through, and refused as busy -- `bdev_may_open()` in the kernel's
/// `block/bdev.c` refuses a device whose writes its file system's mount
/// restricted. The word guards that partition's own node alone, never the
/// whole disk it lies on: the disk's node opens to be written as before,
/// and a program that writes a whole disk is held off a mounted one by its
/// own exclusive open (`O_EXCL`) and the act's lock. The kernel reports the
/// switch nowhere, so it is asked what it does.
fn written_beneath() -> Expectation {
    kernel_claim(
        "write_mounted",
        Level::Three,
        Check::CommandOutputContains {
            argv: [
                "env",
                "LC_ALL=C",
                "sh",
                "-c",
                "exec 2>&1; device=$(findmnt -n -o SOURCE --mountpoint \"$0\") || exit; \
                 [ -b \"$device\" ] || { echo \"$0 is mounted from $device, no block device\"; \
                 exit 1; }; : 3>>\"$device\" && echo \"$device opened to be written\"",
                ESP,
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "Device or resource busy".to_owned(),
        },
    )
}

/// Whether each word of the image's hardening, every argument after the
/// file `$0` holding a kernel's command line, is the last of its name on that
/// line (decision 0102): the words the kernel was given, as the later of two
/// values is the one it keeps -- where the claims above ask what the kernel
/// made of each word, this asks that nothing after it took it back, and holds
/// the three words no running kernel reports. Quotes are taken off as the
/// kernel takes them off, and a name is read as the kernel reads it, `-` and
/// `_` the same (`parameqn`, `kernel/params.c`): `init-on-free=0` takes
/// `init_on_free=1` back. A parameter whose quoted value holds a word of the
/// image's fails the claim, which is the safe side of a reading by words.
/// Each word that is not the last of its name is said, with what is.
const LAST_ON_THE_LINE: &str = "set -f; [ -r \"$0\" ] || exit 2; \
     line=$(tr -d '\"' < \"$0\" | tr -s ' \\t\\n' '\\n\\n\\n' \
     | sed 'h;s/=.*//;y/-/_/;G;s/\\n[^=]*//') || exit 2; failed=0; \
     for want in \"$@\"; do name=$(printf %s \"${want%%=*}\" | tr - _); \
     value=${want#\"${want%%=*}\"}; got=; \
     for word in $line; do case $word in \"$name\"|\"$name\"=*) got=$word;; esac; done; \
     [ \"$got\" = \"$name$value\" ] || { echo \"$name: ${got:-not on the line}, where the image \
     says $want\"; failed=1; }; done; exit $failed";

/// How often KFENCE samples an allocation, in milliseconds: the word of
/// [`kernel_command_line`] a breaker sets back.
const KFENCE_INTERVAL: &str = "100";
