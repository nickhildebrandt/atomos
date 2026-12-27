// SPDX-License-Identifier: Apache-2.0

//! The line's finished releases -- linux-firmware, Intel's microcode and
//! SOF -- each taken as its project signs it or as atomos pins it, dated by
//! its project's own record, and laying what it is for alone.

use atomos_recipe::finished::{Lays, Licensing};
use atomos_recipe::source::{Authentication, Signed};

/// Requirement: linux-firmware comes from its signed release, the tar its
/// maintainer signs; Intel's microcode and SOF, which nobody signs, are
/// pinned by atomos's checksum, said so; SOF lays Intel's signed firmware
/// alone, and the microcode Intel's one directory for every processor
/// (brief: "linux-firmware from its signed tag (`.tar.sign`)", "Intel
/// microcode pinned by SHA-256", "SOF from sof-bin pinned by SHA-256,
/// `intel-signed` only"); each is dated by its project's own record (brief
/// kernelfirmware2). Technique: reading the line's own data, a path of
/// each kind. Oracle: the releases' archives as measured on a build VM
/// (docs/measurements/0365), and the projects' records as read on
/// 2026-12-25 (docs/build/recipes.md).
#[test]
fn the_finished_releases_lay_what_their_projects_sign_or_say() {
    let finished = atomos_base_line::finished().expect("the line's finished releases");
    let release = |name: &str| {
        finished
            .iter()
            .find(|release| release.name.as_str() == name)
            .expect("the release")
    };
    // Each release's moment as its project's own record says it: the
    // signature over linux-firmware's tar, and the GitHub releases'
    // publication of the two nobody signs (brief kernelfirmware2, item 2;
    // docs/build/recipes.md, "Finished releases").
    for (name, released) in [
        ("intel-microcode", "2026-11-10T17:00:14Z"),
        ("linux-firmware", "2026-11-24T21:19:46Z"),
        ("sof-bin", "2026-10-07T16:10:52Z"),
    ] {
        assert_eq!(release(name).released.to_string(), released, "{name}");
    }
    let firmware = release("linux-firmware");
    assert!(matches!(
        firmware.source.authentication,
        Authentication::Signature {
            over: Signed::Decompressed,
            ..
        }
    ));
    assert!(matches!(firmware.licence, Licensing::Whence(_)));
    assert!(
        matches!(&firmware.lays, Lays::Whence(whence) if whence.to.to_string() == "/usr/lib/firmware")
    );
    assert_eq!(
        firmware.laid("linux-firmware-20261124/iwlwifi-so-a0-gf-a0-89.ucode"),
        None
    );
    let microcode = release("intel-microcode");
    let sof = release("sof-bin");
    for unsigned in [microcode, sof] {
        assert!(matches!(
            &unsigned.source.authentication,
            Authentication::Unsigned { reason, .. } if !reason.is_empty()
        ));
    }
    let top = microcode.directory.as_str();
    for (path, laid) in [
        (
            "intel-ucode/06-ba-03",
            Some("/usr/lib/firmware/intel-ucode/06-ba-03"),
        ),
        ("intel-ucode-with-caveats/06-4f-01", None),
        ("license", None),
    ] {
        assert_eq!(
            microcode.laid(&format!("{top}/{path}")).as_deref(),
            laid,
            "{path}"
        );
    }
    let top = sof.directory.as_str();
    for (path, laid) in [
        (
            "sof/sof-tgl.ri",
            Some("/usr/lib/firmware/intel/sof/sof-tgl.ri"),
        ),
        (
            "sof-ipc4/tgl/intel-signed/sof-tgl.ri",
            Some("/usr/lib/firmware/intel/sof-ipc4/tgl/intel-signed/sof-tgl.ri"),
        ),
        ("sof-ace-tplg", Some("/usr/lib/firmware/intel/sof-ace-tplg")),
        ("sof-ipc4/tgl/community/sof-tgl.ri", None),
        ("sof-ipc4-lib/mtl/community", None),
        ("sof/sof-tgl.ldc", None),
        ("tools/sof-logger", None),
        ("install.sh", None),
    ] {
        assert_eq!(
            sof.laid(&format!("{top}/{path}")).as_deref(),
            laid,
            "{path}"
        );
    }
    assert_eq!(
        sof.text_laid("LICENCE.Intel"),
        "/usr/share/doc/sof-bin/LICENCE.Intel"
    );
}
