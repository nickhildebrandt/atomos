// SPDX-License-Identifier: Apache-2.0

//! `blocklist` -- the kernel modules no atomos machine loads, and no image
//! carries.
//!
//! One list, read three ways:
//!
//! - **Not shipped.** dpkg leaves each module's file out of the kernel's
//!   package as it unpacks it, by a `path-exclude` of `atomos_modules::apt`'s
//!   (the owner, 2026-12-20): nothing is deleted from what a package laid
//!   (§12a), the files never arrive, and the kernel's own `postinst` lists
//!   the modules that did with `depmod`, so `modules.dep` and its siblings
//!   name no module that is not there.
//! - **Proven not missed, and not built in.** After the kernel is installed,
//!   `atomos_modules::kernel` reads every module that stayed for the modules
//!   it needs, as the kernel's build wrote them into its `.modinfo`, and
//!   refuses an image in which a module that stayed needs one that did not:
//!   dropping a module never breaks another. It refuses a kernel whose
//!   `modules.builtin` names a blocked module too: a module built in is
//!   never loaded, so nothing that refuses a load reaches it.
//! - **Refused by the kernel**, by name, whoever asks and from wherever:
//!   [`WORD`], `module_blacklist=` on the kernel's command line, which the
//!   signed UKI carries ([`super::kernel_command_line`]) -- defence in depth
//!   for a module that reaches the machine another way.
//!
//! ## Why the kernel's own list, and not `modprobe`'s
//!
//! kmod's `install <module> /bin/false` ran a shell line for every load it
//! refused (`modprobe.d(5)`: an `install` command is run through
//! `/bin/sh -c`), and it refused only what asked `modprobe`: a signed copy
//! of a blocked module loaded by hand with `insmod`, from any path, was not
//! refused at all. The kernel reads `module_blacklist=` once, as it boots,
//! into a parameter nobody can change while it runs (`core_param`, mode
//! 0400: `/sys/module/kernel/parameters/module_blacklist`), and
//! `load_module()` compares every module's name with it before anything of
//! the module runs (`early_mod_check()`, right after the signature is
//! checked): a listed name is refused with `EPERM` and `Module <name> is
//! blacklisted` in the kernel's log, for `init_module` and `finit_module`
//! alike -- the kernel's own `request_module`, `modprobe` from udev by an
//! alias, a dependency `modprobe` loads first, and `insmod` from anywhere.
//! `blacklisted()` compares the name byte for byte, as Kbuild spells it --
//! with `_` where a file's name has `-` -- so [`WORD`] lists each name as
//! a module's [`Name`] spells it. Read in Debian's own source of its kernel,
//! `linux-source-6.12` 6.12.122-1, `kernel/module/main.c`:
//! `blacklisted()` and its `core_param` at lines 2561 to 2578, its call in
//! `early_mod_check()` at 3036 to 3038, which `load_module()` makes at 3097,
//! after `module_sig_check()` at 3084; `init_module` (3278) and
//! `finit_module` (3432) both end in `load_module()`. The message is in
//! the binary of Debian's `6.12.121+deb13-amd64` too, and the testkit's
//! QEMU guest sees the refusal, the message and the parameter's value.
//!
//! The categories are the owner's (Q-064, Q-074; NVIDIA's, decision 0407;
//! the HID bridges', the coordinator's ruling D-20261229-2346-2 on the
//! owner's decision 0310 and the owner's words of 2026-12-27,
//! D-20261227-1233 and D-20261227-1240); the names are the Debian kernel's,
//! each root with everything that depends on it.

use atomos_kernel_modules::Name;

/// What no atomos machine loads, by category, with the reason each category is
/// here.
///
/// Signed is not the same as wanted: every one of these is a Debian module
/// with a Debian signature, and every one of them is attack surface on a
/// machine that has no use for it. The categories are the owner's (Q-064; the
/// HID bridges', the coordinator's ruling D-20261229-2346-2 on the owner's
/// decision 0310 and the owner's words of 2026-12-27, D-20261227-1233 and
/// D-20261227-1240); the names are the Debian kernel's, each root with
/// everything that depends on it.
pub const BLOCKED: &[(&str, &[&str])] = &[
    (
        "network protocols no atomos machine speaks and no hardware needs, and \
         the drivers that exist only to carry them. CAN, ATM, 802.15.4, NFC, \
         Phonet, L2TP and qrtr are not here: each is also how a real device talks",
        &[
            // Transports nothing here uses, each a history of remote bugs.
            "dccp",
            "dccp_diag",
            "dccp_ipv4",
            "dccp_ipv6",
            "sctp",
            "sctp_diag",
            "rds",
            "rds_rdma",
            "rds_tcp",
            "tipc",
            "tipc_diag",
            "kcm",
            "smc",
            "smc_diag",
            "llc2",
            // AppleTalk, and the 802.2 helpers only it and IPX use. `llc`
            // itself stays: the bridge's spanning tree needs it.
            "appletalk",
            "psnap",
            "p8022",
            // AFS's transport, and the filesystem that is its only user.
            "rxrpc",
            "kafs",
            // Amateur radio, and the drivers that exist only to carry it.
            "ax25",
            "netrom",
            "rose",
            "6pack",
            "baycom_par",
            "baycom_ser_fdx",
            "baycom_ser_hdx",
            "bpqether",
            "hdlcdrv",
            "mkiss",
            "yam",
        ],
    ),
    (
        "FireWire: a bus with direct memory access and no use on these machines. \
         Thunderbolt is not here -- docks and displays use it",
        &[
            "firewire-core",
            "firewire-ohci",
            "firewire-sbp2",
            "firewire-net",
            "sbp_target",
            "firedtv",
            "snd-firewire-lib",
            "snd-bebob",
            "snd-dice",
            "snd-fireface",
            "snd-firewire-digi00x",
            "snd-firewire-motu",
            "snd-firewire-tascam",
            "snd-fireworks",
            "snd-isight",
            "snd-oxfw",
        ],
    ),
    (
        "old filesystems a machine has no reason to mount, and whose parsers are \
         a way in for a crafted disk -- a stranger's stick names its own type to \
         libblkid, and the media service mounts only the owner's (Q-636 as \
         amended by D-20261223-0532-2 and D-20261227-1338-2), but a module that \
         is loadable is a parser a medium can reach. squashfs is not here: the \
         image is one. Nor is udf: DVDs, Blu-ray discs and Windows' installation \
         media are UDF, which the media service mounts read-only alone, by the \
         person's act (Q-636)",
        &[
            // Not built in Debian's kernel today; listed so that it stays out
            // if it ever is.
            "cramfs",
            // Built, and refused: a Mac's HFS and HFS+ among them, which stay
            // blocked (Q-636).
            "freevxfs",
            "jffs2",
            "hfs",
            "hfsplus",
            "gfs2",
            // And the rest of the exotic ones no atomos machine mounts (Q-074),
            // ReiserFS among them.
            "adfs",
            "affs",
            "befs",
            "bfs",
            "efs",
            "hpfs",
            "minix",
            "nilfs2",
            "omfs",
            "qnx4",
            "qnx6",
            "romfs",
            "sysv",
            "ufs",
            "reiserfs",
            // The rarely used file systems that leave the kernel (krn-3's
            // fourth group, D-20261227-1338): JFS, which Debian's 6.12 still
            // builds.
            "jfs",
            // F2FS leaves the kernel and Q-636's list (D-20261227-1338-2).
            "f2fs",
            // OCFS2, a cluster file system no atomos machine shares a disk by
            // (03-kernelcut's cluster file systems, which the owner confirmed
            // in krn-1), with every module of its stack: a stick that
            // carries its superblock reaches none of its parsers.
            "ocfs2",
            "ocfs2_dlm",
            "ocfs2_dlmfs",
            "ocfs2_nodemanager",
            "ocfs2_stack_o2cb",
            "ocfs2_stack_user",
            "ocfs2_stackglue",
        ],
    ),
    (
        "a virtual video device for testing drivers, which has been the way in \
         for more than one privilege escalation",
        &["vivid"],
    ),
    (
        "the iSCSI initiator and the host adapters that offload it: no atomos \
         machine attaches iSCSI storage, and a disk an iSCSI target announces \
         brings words of its own to udev, which systemd before 261 hands on \
         unchecked to start units as root (GHSA-m8q3-73v4-wvg7, whose own \
         workaround this is)",
        &[
            "scsi_transport_iscsi",
            "libiscsi",
            "libiscsi_tcp",
            "iscsi_tcp",
            // Each adapter's driver needs the initiator's modules: listed by
            // name so that the kernel refuses each by its own (Debian's
            // 6.12.122 `modules.dep`).
            "libcxgbi",
            "cxgb3i",
            "cxgb4i",
            "bnx2i",
            "qedi",
            "be2iscsi",
            "qla4xxx",
            "ib_iser",
        ],
    ),
    (
        "NVIDIA's graphics drivers: atomos 1.0 supports no NVIDIA graphics \
         (decision 0407, D-20261227-1051), so an NVIDIA card stays without a \
         driver, where the kernel's runtime power management lets it sleep, \
         and a machine's console stays on the firmware's framebuffer",
        &[
            // The open driver of every NVIDIA card.
            "nouveau",
            // Its successor, a core and a DRM driver over it (Linux 6.15
            // and 6.16): not built in Debian's kernel today; listed so that
            // they stay out if they ever are.
            "nova_core",
            "nova",
            // The TV encoders of NVIDIA's cards of before 2006, whose one
            // user is nouveau (Kconfig `DRM_I2C_CH7006`, `DRM_I2C_SIL164`).
            "ch7006",
            "sil164",
            // VirtualLink, the alternate mode of the USB-C port of NVIDIA's
            // cards of 2018 and 2019: its one user is such a card.
            "typec_nvidia",
            // The I2C controller on such a card that reaches its port's
            // controller (Kconfig `I2C_NVIDIA_GPU`), and the framebuffer
            // drivers of NVIDIA's cards, which would take one the firmware's
            // framebuffer draws on (`FB_NVIDIA`, `FB_RIVA`): not built in
            // Debian's kernel today; listed so that they stay out if they
            // ever are. Each by its file's name, as the kernel's makefile
            // names it.
            "i2c-nvidia-gpu",
            "nvidiafb",
            "rivafb",
        ],
    ),
    (
        "the HID bridges of makers' boards: the kernel gives a USB device that \
         says it is one an I2C bus, GPIO lines, an ADC or a framebuffer, chosen \
         by the IDs the device gives alone, and decision 0310 admits a HID \
         interface at a locked machine, where the driver those IDs name binds. \
         No supported machine has one (D-20261229-2346-2: neither built nor \
         loaded; decision 0310's bridges are the blocklist's)",
        &[
            // Each a leaf: no module of Debian's 6.12 needs one
            // (`modules.dep`), and none is built in. The IDs each binds on
            // the USB bus, its `hid_device_id` table, and what it gives
            // there, as Debian's 6.12.121 modules register it: Silicon
            // Labs' CP2112 (10c4:ea90), an I2C bus and GPIO lines; FTDI's
            // FT260 (0403:6030), an I2C bus; Microchip's MCP2221
            // (04d8:00dd), an I2C bus, GPIO lines, an ADC and a DAC; and
            // the picoLCD (04d8:c002, and its boot loader 04d8:f002), a
            // framebuffer, a backlight, LEDs and an infrared receiver.
            "hid-cp2112",
            "hid-ft260",
            "hid-mcp2221",
            "hid-picolcd",
        ],
    ),
];

/// Every name [`BLOCKED`] lists, in its order.
pub fn names() -> impl Iterator<Item = &'static str> {
    BLOCKED
        .iter()
        .flat_map(|(_, modules)| modules.iter().copied())
}

/// Whether the module `name` is one [`BLOCKED`] lists, its name compared as
/// kmod compares one ([`Name`]: a `-` and a `_` one character).
#[must_use]
pub fn blocked(name: &Name) -> bool {
    names().any(|blocked| Name::new(blocked) == *name)
}

/// The kernel's parameter that refuses a module by its name, as
/// `kernel/module/main.c` declares it.
pub const PARAMETER: &str = "module_blacklist";

/// The word of the kernel's command line that refuses every module
/// [`BLOCKED`] lists: [`PARAMETER`], `=`, and each name as its [`Name`]
/// spells it, apart by commas, in [`BLOCKED`]'s order -- what `blacklisted()` splits
/// at commas and compares byte for byte. Built from [`BLOCKED`] as the
/// crate is compiled, so that the list is the one source of both.
pub const WORD: &str = match core::str::from_utf8(&SPELT) {
    Ok(word) => word,
    // Every byte is one of the list's ASCII names, a comma or the
    // parameter: a list that broke that would stop the build here.
    Err(_) => panic!("the module blocklist's word is not text"),
};

/// What [`WORD`] gives [`PARAMETER`]: every name, as the running kernel
/// reports them in `/sys/module/kernel/parameters/module_blacklist`.
pub const LISTED: &str = WORD.split_at(PARAMETER.len() + 1).1;

/// [`WORD`]'s bytes.
const SPELT: [u8; WORD_LENGTH] = spelt();

/// How long [`WORD`] is: the parameter, `=`, every name and a comma
/// between each two.
const WORD_LENGTH: usize = word_length();

/// [`WORD_LENGTH`], counted.
const fn word_length() -> usize {
    let mut length = PARAMETER.len() + 1;
    let mut listed = 0;
    let mut category = 0;
    while category < BLOCKED.len() {
        let modules = BLOCKED[category].1;
        let mut module = 0;
        while module < modules.len() {
            length += modules[module].len();
            listed += 1;
            module += 1;
        }
        category += 1;
    }
    length + listed - 1
}

/// [`WORD`], written byte by byte: each name's `-` a `_`, as its [`Name`]
/// spells it -- that fold again, here, because a `const` cannot call
/// [`Name::new`]; the test below holds the two to one spelling.
const fn spelt() -> [u8; WORD_LENGTH] {
    let mut out = [0_u8; WORD_LENGTH];
    let mut at = 0;
    let parameter = PARAMETER.as_bytes();
    while at < parameter.len() {
        out[at] = parameter[at];
        at += 1;
    }
    out[at] = b'=';
    at += 1;
    let mut category = 0;
    while category < BLOCKED.len() {
        let modules = BLOCKED[category].1;
        let mut module = 0;
        while module < modules.len() {
            if out[at - 1] != b'=' {
                out[at] = b',';
                at += 1;
            }
            let name = modules[module].as_bytes();
            let mut byte = 0;
            while byte < name.len() {
                out[at] = if name[byte] == b'-' { b'_' } else { name[byte] };
                at += 1;
                byte += 1;
            }
            module += 1;
        }
        category += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use atomos_kernel_modules::Name;

    use super::{BLOCKED, LISTED, SPELT, WORD, WORD_LENGTH, blocked, names, spelt, word_length};

    #[test]
    fn the_word_is_built_as_it_runs_as_it_was_built_as_the_crate_compiled() {
        // The two `const fn`s run here as well as in the compiler: what
        // they give at run time is what the constants hold, and that is the
        // list joined the plain way (oracle: `names`, `Name`, `join`).
        assert_eq!(word_length(), WORD_LENGTH);
        assert_eq!(spelt(), SPELT);
        let joined: Vec<String> = names().map(|name| Name::new(name).to_string()).collect();
        assert_eq!(WORD, format!("module_blacklist={}", joined.join(",")));
        assert_eq!(LISTED, joined.join(","));
    }

    #[test]
    fn a_name_is_blocked_however_its_separators_are_spelt() {
        let blocked = |name: &str| blocked(&Name::new(name));
        assert!(blocked("firewire-core"));
        assert!(blocked("firewire_core"));
        assert!(blocked("snd_firewire_lib"));
        assert!(blocked("sbp-target"));
        assert!(!blocked("squashfs"));
        assert!(!blocked("firewire"));
        // UDF is mounted, read-only (Q-636); HFS+ is not.
        assert!(!blocked("udf"));
        assert!(blocked("hfsplus"));
        // NVIDIA's drivers (decision 0407), the core and the DRM driver of
        // nova among them.
        assert!(blocked("nouveau"));
        assert!(blocked("nova-core"));
        assert!(blocked("nova"));
        assert!(blocked("typec-nvidia"));
        assert!(blocked("i2c-nvidia-gpu"));
        assert!(blocked("nvidiafb"));
        assert!(blocked("rivafb"));
        // The four HID bridges (D-20261229-2346-2), in either spelling;
        // the HID bus's own modules and the generic driver are not.
        assert!(blocked("hid-cp2112"));
        assert!(blocked("hid_ft260"));
        assert!(blocked("hid-mcp2221"));
        assert!(blocked("hid_picolcd"));
        assert!(!blocked("hid"));
        assert!(!blocked("usbhid"));
        assert!(!blocked("hid-generic"));
    }

    /// Verifies: REQ-PERIPHERAL-136, REQ-PERIPHERAL-22. Technique: partition.
    /// Oracle: specification, Q-636 as amended by D-20261223-0532-2 and
    /// D-20261227-1338-2, and the attack-r13 proof that Debian's 6.12 loads
    /// `jfs`, `reiserfs`, `ocfs2` and `f2fs` for a stick.
    /// Every kernel type the media service mounts a person's medium as stays
    /// loadable, and the file systems the owner cut are refused by name.
    #[test]
    fn the_media_service_s_types_stay_loadable_and_those_the_owner_cut_do_not() {
        for file_system in &atomos_media_interface::FILE_SYSTEMS {
            assert!(
                !blocked(&Name::new(file_system.kernel)),
                "{}",
                file_system.kernel
            );
        }
        for cut in [
            "jfs",
            "f2fs",
            "reiserfs",
            "ocfs2",
            "ocfs2_stack_o2cb",
            "ocfs2_stack_user",
            "ocfs2_stackglue",
            "ocfs2_nodemanager",
            "ocfs2_dlm",
            "ocfs2_dlmfs",
        ] {
            assert!(blocked(&Name::new(cut)), "{cut}");
        }
    }

    #[test]
    fn every_name_is_listed_once_and_every_category_says_why() {
        let mut seen: Vec<Name> = names().map(Name::new).collect();
        let listed = seen.len();
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), listed, "a module listed twice");
        assert_eq!(
            listed,
            BLOCKED
                .iter()
                .map(|(_, modules)| modules.len())
                .sum::<usize>()
        );
        for (why, modules) in BLOCKED {
            assert!(!why.is_empty() && !modules.is_empty(), "{why}");
        }
    }
}
