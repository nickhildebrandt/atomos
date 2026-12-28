// SPDX-License-Identifier: Apache-2.0

//! What the daemon says of the machine's fully qualified name: the
//! kernel's host name, resolved on the machine as `hostname -f` resolves it
//! -- getaddrinfo(3) with `AI_CANONNAME` -- through `getent ahosts`, which
//! glibc carries and prints the canonical name with; `hostname` is no
//! program of the image (archreview-r26 R26-6).

use atomos_error::said;

use crate::answer::{Answer, PATIENCE, output_within};

/// The kernel's host name.
const KERNEL_HOSTNAME: &str = "/proc/sys/kernel/hostname";

/// The machine's ID, whose first eight digits complete a device's name.
const MACHINE_ID: &str = "/etc/machine-id";

/// The answer to `fully-named <host|device> <name> <domain>`, or `None`
/// where the claim is of another kind.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    let ("fully-named", [whose, name, domain]) = (kind, fields) else {
        return None;
    };
    let machine_id = std::fs::read_to_string(MACHINE_ID);
    let short = match named(
        whose,
        name,
        machine_id.as_deref().map_err(|error| said(error)),
    ) {
        Ok(short) => short,
        Err(why) => return Some(Answer::Failed(why)),
    };
    let kernel = std::fs::read_to_string(KERNEL_HOSTNAME).map_err(|error| said(&error));
    Some(answered(&format!("{short}.{domain}"), kernel, resolved))
}

/// The answer where the kernel's name is `kernel` and `resolve` resolves a
/// name as the machine does.
fn answered(
    expected: &str,
    kernel: Result<String, String>,
    resolve: impl Fn(&str) -> Result<String, String>,
) -> Answer {
    match kernel {
        Ok(kernel) => judged(expected, kernel.trim(), resolve(kernel.trim())),
        Err(why) => Answer::Failed(format!("{KERNEL_HOSTNAME} cannot be read: {why}")),
    }
}

/// The name the machine is to have: `name`, or for a device the class
/// `name`, `-` and the first eight digits of its machine ID.
fn named(whose: &str, name: &str, machine_id: Result<&str, String>) -> Result<String, String> {
    match whose {
        "host" => Ok(name.to_owned()),
        "device" => {
            let id = machine_id.map_err(|why| format!("{MACHINE_ID} cannot be read: {why}"))?;
            let digits = id.trim().get(..8).filter(|digits| {
                digits.len() == 8 && digits.bytes().all(|digit| digit.is_ascii_hexdigit())
            });
            digits
                .map(|digits| format!("{name}-{digits}"))
                .ok_or_else(|| format!("{MACHINE_ID} holds no machine ID: {:?}", id.trim()))
        }
        _ => Err(format!("{whose:?} is no machine's name")),
    }
}

/// What `getent ahosts <name>` says is `name`'s canonical name.
fn resolved(name: &str) -> Result<String, String> {
    let ran = output_within(&["getent", "ahosts", name], PATIENCE)?;
    canonical(name, ran.worked, &ran.printed)
}

/// The canonical name `getent ahosts` printed: the third word of its first
/// line, which it prints the name `AI_CANONNAME` gave with; that nothing
/// answered for `name` where it did not work.
fn canonical(name: &str, worked: bool, printed: &str) -> Result<String, String> {
    if !worked {
        return Err(format!("nothing on the machine resolves {name}"));
    }
    printed
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(2))
        .map(str::to_owned)
        .ok_or_else(|| format!("{name} resolves to no canonical name: {:?}", printed.trim()))
}

/// Whether the kernel's name `kernel` resolved, as `canonical` says, to
/// `expected`, compared whole.
fn judged(expected: &str, kernel: &str, canonical: Result<String, String>) -> Answer {
    match canonical {
        Ok(found) => Answer::compared(
            found == expected,
            format!("the kernel's name {kernel} resolves to {found}"),
            expected.to_owned(),
            found,
        ),
        Err(why) => Answer::Failed(why),
    }
}

#[cfg(test)]
mod tests {
    use super::{about, answered, canonical, judged, named};
    use crate::answer::Answer;

    #[test]
    fn a_host_s_name_is_its_own_and_a_device_s_its_class_and_its_id_s_digits() {
        // Technique: equivalence partitioning of whose name it is and of the
        // machine ID. Oracle: machine-id(5), 32 lowercase hexadecimal digits.
        assert_eq!(
            named("host", "gw01", Err("none".to_owned())),
            Ok("gw01".to_owned())
        );
        assert_eq!(
            named("device", "kiosk", Ok("0123abcd4567ef890123abcd4567ef89\n")),
            Ok("kiosk-0123abcd".to_owned())
        );
        assert_eq!(
            named("device", "kiosk", Ok("uninitialized\n")),
            Err("/etc/machine-id holds no machine ID: \"uninitialized\"".to_owned())
        );
        assert_eq!(
            named("device", "kiosk", Ok("0123")),
            Err("/etc/machine-id holds no machine ID: \"0123\"".to_owned())
        );
        assert_eq!(
            named("device", "kiosk", Err("gone".to_owned())),
            Err("/etc/machine-id cannot be read: gone".to_owned())
        );
        assert_eq!(
            named("guest", "x", Ok("")),
            Err("\"guest\" is no machine's name".to_owned())
        );
    }

    #[test]
    fn the_canonical_name_is_the_third_word_of_getent_s_first_line() {
        // Oracle: glibc's getent(1) `ahosts`, which prints the address, the
        // socket type, and on the first line the canonical name.
        let printed = "127.0.1.1       STREAM gw01.office.example.com\n\
                       127.0.1.1       DGRAM  \n127.0.1.1       RAW    \n";
        assert_eq!(
            canonical("gw01", true, printed),
            Ok("gw01.office.example.com".to_owned())
        );
        assert_eq!(
            canonical("gw01", false, ""),
            Err("nothing on the machine resolves gw01".to_owned())
        );
        assert_eq!(
            canonical("gw01", true, "127.0.1.1 STREAM\n"),
            Err("gw01 resolves to no canonical name: \"127.0.1.1 STREAM\"".to_owned())
        );
    }

    #[test]
    fn the_name_is_compared_whole_and_said_with_what_it_resolved_to() {
        let full = "gw01.office.example.com";
        assert_eq!(judged(full, "gw01", Ok(full.to_owned())).word(), "ok");
        // A part of it is in longer names: whole, or failed.
        let longer = judged(full, "gw01", Ok(format!("{full}.evil")));
        assert_eq!(longer.word(), "failed");
        assert!(format!("{longer:?}").contains("resolves to gw01.office.example.com.evil"));
        let Answer::Failed(why) = judged(full, "gw01", Err("nothing".to_owned())) else {
            panic!("an unresolved name fails");
        };
        assert_eq!(why, "nothing");
    }

    #[test]
    fn the_kernel_s_name_is_the_one_resolved_and_an_unread_one_fails() {
        let full = "gw01.office.example.com";
        let resolve = |name: &str| {
            assert_eq!(name, "gw01", "the kernel's name, trimmed");
            Ok(full.to_owned())
        };
        assert_eq!(
            answered(full, Ok("gw01\n".to_owned()), resolve).word(),
            "ok"
        );
        let Answer::Failed(why) = answered(full, Err("gone".to_owned()), resolve) else {
            panic!("an unread name fails");
        };
        assert_eq!(why, "/proc/sys/kernel/hostname cannot be read: gone");
    }

    #[test]
    fn the_claim_asks_the_kernel_s_name_of_the_machine_it_runs_on() {
        assert!(about("file-equals", &["a", "b"]).is_none());
        let Some(Answer::Failed(why)) = about("fully-named", &["guest", "x", "y"]) else {
            panic!("no machine's name fails");
        };
        assert_eq!(why, "\"guest\" is no machine's name");
        // Whatever this machine resolves its name to, it is not under a
        // domain no machine has: asked, and failed with what it found.
        let asked = about("fully-named", &["host", "atomos-nobody", "invalid"]).expect("judged");
        assert_eq!(asked.word(), "failed", "{asked:?}");
    }
}
