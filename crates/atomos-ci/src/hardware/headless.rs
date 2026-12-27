// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask hardware headless`: the compositor started headless on the
//! machine under test names the GPU's render node it draws on, and serves
//! its clients DMA-BUF buffers with feedback on that node, so that Mesa's
//! Wayland clients draw on the same GPU (roadmap M22.467, a claim of
//! M22.33's runs; decision 0263; decision 0113's GR-21).
//!
//! It is a claim the driver asks itself, as it asks the reboot: no program
//! of the harness's starts another (§3), and the driver starts the
//! compositor as it starts the harness -- a transient unit of root's whose
//! output goes to files beside the harness's -- here of `Type=notify`, so
//! that the start returns once the compositor told systemd it serves, with
//! every line it says before that written. Its lines are read, the unit and
//! its files taken away, and the lines judged ([`judged`]): held where the
//! headless screen's line names a render node, `/dev/dri/renderD<n>`, and
//! no reason for telling its clients none, and the DMA-BUF line serves
//! version 5 sampled on the DRM device 226:`<n>` -- that node; failed where
//! it names none, or serves another or none; invalid where the compositor
//! did not say what draws it.

use std::path::PathBuf;

use atomos_output::Output;
use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

use super::record::Row;
use super::remote::{CONNECT, Remote};
use super::{
    DIRECTORY, Error, Fault, Options, STEP, cleared, identity, kept, machine, now, renderer_of,
    step,
};

/// The claim's word, in the trend.
pub const CLAIM: &str = "headless-node";

/// The requirements the claim traces to.
pub const REQUIREMENTS: [&str; 4] = ["R20.1", "M22.467", "M22.33", "0263"];

/// The compositor's program in the machine's image.
pub const COMPOSITOR: &str = "/usr/lib/atomos/atomos-compositor";

/// The transient unit the compositor runs as, and its runtime directory,
/// which the compositor binds its display's socket in.
pub const UNIT: &str = "atomos-hardware-headless";

/// What the compositor says of its headless screen before it serves.
pub const DRAWN: &str = "the headless screen is drawn by ";

/// What the headless screen's line adds where its clients are told no
/// render node, before the reason.
pub const NO_NODE: &str = ", and names its clients no render node: ";

/// What the compositor says of DMA-BUF buffers before it serves.
pub const SERVED: &str = "DMA-BUF buffers are ";

/// The DRM major number, a render node's: `renderD128` is 226:128.
const DRM_MAJOR: u32 = 226;

/// `headless`: the claim asked of one machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Headless {
    /// The machine.
    pub remote: Remote,
    /// The trend file, where not the machine's default.
    pub trend: Option<PathBuf>,
}

/// `headless`'s words read.
///
/// # Errors
///
/// A usage error, named.
pub fn read(rest: &[String]) -> Result<Headless, Error> {
    let mut options = Options {
        command: "headless",
        words: rest.iter(),
    };
    let (mut destination, mut known_hosts, mut trend) = (None, None, None);
    while let Some(word) = options.words.next() {
        match word.as_str() {
            "--machine" => {
                let value = machine(options.value(word)?)?;
                options.once(word, &mut destination, value)?;
            }
            "--known-hosts" => {
                let value = PathBuf::from(options.value(word)?);
                options.once(word, &mut known_hosts, value)?;
            }
            "--trend" => {
                let value = PathBuf::from(options.value(word)?);
                options.once(word, &mut trend, value)?;
            }
            other => {
                return Err(Error::Word {
                    command: "headless",
                    word: other.to_owned(),
                });
            }
        }
    }
    Ok(Headless {
        remote: Remote {
            destination: destination.ok_or(Error::Missing {
                command: "headless",
                what: "--machine",
            })?,
            known_hosts,
        },
        trend,
    })
}

/// The files the compositor's output and errors go to, beside the
/// harness's.
#[must_use]
pub fn files() -> [String; 2] {
    [
        format!("{DIRECTORY}/{CLAIM}.out"),
        format!("{DIRECTORY}/{CLAIM}.err"),
    ]
}

/// The words that start the compositor headless as [`UNIT`], its output
/// and errors going to `files`: `systemd-run` returns once the compositor
/// told systemd it serves (`Type=notify`), or failed to.
#[must_use]
pub fn started(files: &[String; 2]) -> Vec<String> {
    vec![
        "systemd-run".to_owned(),
        "--quiet".to_owned(),
        format!("--unit={UNIT}"),
        "--property=Type=notify".to_owned(),
        format!("--property=RuntimeDirectory={UNIT}"),
        format!("--property=StandardOutput=file:{}", files[0]),
        format!("--property=StandardError=file:{}", files[1]),
        COMPOSITOR.to_owned(),
        "--headless".to_owned(),
    ]
}

/// `line` without the priority a program prefixes it with on its standard
/// error where no journal reads it (`<6>`).
fn unprefixed(line: &str) -> &str {
    line.strip_prefix('<')
        .and_then(|rest| rest.split_once('>'))
        .filter(|(priority, _)| {
            !priority.is_empty() && priority.bytes().all(|byte| byte.is_ascii_digit())
        })
        .map_or(line, |(_, text)| text)
}

/// The minor number of the render node the headless screen's line `drawn`
/// names, `/dev/dri/renderD<n>`, where it names one.
fn render_node(drawn: &str) -> Option<u32> {
    let (_, after) = drawn.split_once(" on /dev/dri/renderD")?;
    let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// What the DMA-BUF line `served` says its clients are told: the version
/// served, and the DRM device, major and minor, where it names one.
fn told(served: &str) -> Option<(u32, Option<(u32, u32)>)> {
    let (_, after) = served.split_once("(zwp_linux_dmabuf_v1 version ")?;
    let (version, rest) = after.split_once(')')?;
    let device = rest
        .rsplit_once("sampled on the DRM device ")
        .and_then(|(_, device)| device.trim_end().split_once(':'))
        .and_then(|(major, minor)| Some((major.parse().ok()?, minor.parse().ok()?)));
    Some((version.parse().ok()?, device))
}

/// The claim judged from what the compositor `said` before it served.
#[must_use]
pub fn judged(said: &str) -> Conclusion {
    let lines: Vec<&str> = said.lines().map(unprefixed).collect();
    let Some(drawn) = lines.iter().find(|line| line.starts_with(DRAWN)) else {
        let last: Vec<&str> = lines.iter().rev().take(10).rev().copied().collect();
        return record(
            Verdict::Invalid,
            Vec::new(),
            vec![format!(
                "the compositor did not say what draws its headless screen; its last lines: {}",
                last.join(" | ")
            )],
        );
    };
    let served = lines.iter().find(|line| line.starts_with(SERVED));
    let mut evidence = vec![(*drawn).to_owned()];
    evidence.push(served.map_or_else(
        || "the compositor said nothing of DMA-BUF buffers".to_owned(),
        |served| (*served).to_owned(),
    ));
    let named = render_node(drawn).filter(|_| !drawn.contains(NO_NODE));
    let offered = served.and_then(|line| told(line));
    let mut measures = Vec::new();
    if let Some(minor) = named {
        measures.push(count("render-node-minor", minor));
    }
    if let Some((version, _)) = offered {
        measures.push(count("dmabuf-version", version));
    }
    let verdict = match (named, offered) {
        (Some(minor), Some((5, Some(device)))) if device == (DRM_MAJOR, minor) => Verdict::Held,
        _ => Verdict::Failed,
    };
    record(verdict, measures, evidence)
}

/// A count measured as `name`.
fn count(name: &str, value: u32) -> Measure {
    Measure {
        name: name.to_owned(),
        value: i64::from(value),
        unit: Unit::Count,
    }
}

/// A record of the claim.
fn record(verdict: Verdict, measures: Vec<Measure>, evidence: Vec<String>) -> Conclusion {
    Conclusion {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.map(str::to_owned).to_vec(),
        verdict,
        measures,
        evidence,
    }
}

/// The claim asked of `headless`'s machine: the trend's row. A start the
/// machine refused is judged by what the compositor said all the same, the
/// refusal its evidence.
fn asked(headless: &Headless) -> Result<Row, Fault> {
    let remote = &headless.remote;
    let before = identity(remote, CONNECT, STEP)?;
    step(
        remote,
        CONNECT,
        &["install", "-d", "-m", "0700", DIRECTORY],
        None,
        STEP,
    )?;
    let files = files();
    let [output, errors] = &files;
    cleared(remote, UNIT, [output, errors])?;
    let words = started(&files);
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let refused = match step(remote, CONNECT, &words, None, STEP) {
        Ok(_) => None,
        Err(fault @ Fault::Refused { .. }) => Some(atomos_error::said(&fault)),
        Err(fault) => {
            let _ = cleared(remote, UNIT, [output, errors]);
            return Err(fault);
        }
    };
    let said = step(remote, CONNECT, &["cat", "--", errors], None, STEP)?;
    cleared(remote, UNIT, [output, errors])?;
    let mut record = judged(&String::from_utf8_lossy(&said));
    record.evidence.extend(refused);
    let renderer = renderer_of(remote, &before.boot);
    Ok(Row {
        time: now(),
        machine: remote.destination.clone(),
        boot: before.boot,
        image: before.image,
        harness: None,
        status: None,
        renderer,
        record,
    })
}

/// `headless` asked and its row kept: the status the run ends with.
#[must_use]
pub fn made(headless: &Headless, output: &Output) -> u8 {
    match asked(headless) {
        Ok(row) => kept(
            row,
            headless.trend.as_deref(),
            headless.remote.host(),
            output,
        ),
        Err(fault) => {
            output.error(&atomos_error::said(&fault));
            fault.status()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_test_record::{Measure, Unit, Verdict};

    use super::{CLAIM, Headless, files, judged, read, started};
    use crate::hardware::Error;
    use crate::hardware::remote::Remote;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    /// What the compositor says headless on the test laptop's Iris Xe,
    /// told the render node it draws on (the brief's expected lines).
    const ON_THE_GPU: &str = "\
<6>the headless screen is drawn by Mesa Intel(R) Iris(R) Xe Graphics (TGL GT2) on /dev/dri/renderD128, of the card /dev/dri/card1
<6>DMA-BUF buffers are served (zwp_linux_dmabuf_v1 version 5): 61 formats and modifiers, sampled on the DRM device 226:128
<6>serving wayland-1 headless, 1280x800
";

    /// What it says on a build machine, Mesa's software device.
    const ON_THE_SOFTWARE_DEVICE: &str = "\
<6>the headless screen is drawn by llvmpipe (LLVM 19.1.7, 256 bits), and names its clients no render node: the display's device names no DRM render node (EGL said 0x3000)
<6>DMA-BUF buffers are served (zwp_linux_dmabuf_v1 version 3): 61 formats and modifiers, on no DRM device, so clients draw in software
";

    /// What it says on a virtio GPU without 3D: `kms_swrast` on its node.
    const ON_A_NODE_DRAWN_IN_SOFTWARE: &str = "\
<6>the headless screen is drawn by llvmpipe (LLVM 19.1.7, 256 bits) on /dev/dri/renderD128, of the card /dev/dri/card0, and names its clients no render node: the display's render node is drawn on by llvmpipe (LLVM 19.1.7, 256 bits), a software rasteriser
<6>DMA-BUF buffers are served (zwp_linux_dmabuf_v1 version 3): 61 formats and modifiers, on no DRM device, so clients draw in software
";

    /// Verifies: R20.1, M22.467. Technique: partition. Oracle: specification.
    ///
    /// Held only where the line names a render node with no reason and the
    /// DMA-BUF line serves version 5 on that node; a node served that is
    /// not the one named, a software rasteriser on a node, and Mesa's
    /// software device each fail; nothing said is invalid.
    #[test]
    fn the_headless_compositor_holds_only_where_it_serves_the_node_it_names() {
        let held = judged(ON_THE_GPU);
        assert_eq!(held.verdict, Verdict::Held, "{held:?}");
        assert_eq!(held.claim, CLAIM);
        assert_eq!(
            held.measures,
            [
                Measure {
                    name: "render-node-minor".to_owned(),
                    value: 128,
                    unit: Unit::Count
                },
                Measure {
                    name: "dmabuf-version".to_owned(),
                    value: 5,
                    unit: Unit::Count
                }
            ]
        );
        assert!(
            held.evidence[0].starts_with("the headless screen is drawn by Mesa Intel"),
            "{held:?}"
        );
        let elsewhere = judged(&ON_THE_GPU.replace("226:128", "226:129"));
        assert_eq!(elsewhere.verdict, Verdict::Failed, "{elsewhere:?}");
        let unfed = judged(&ON_THE_GPU.replace("version 5", "version 4"));
        assert_eq!(unfed.verdict, Verdict::Failed, "{unfed:?}");
        let unserved = judged(ON_THE_GPU.lines().next().unwrap_or_default());
        assert_eq!(unserved.verdict, Verdict::Failed, "{unserved:?}");
        assert_eq!(
            unserved.evidence[1],
            "the compositor said nothing of DMA-BUF buffers"
        );
        for software in [ON_THE_SOFTWARE_DEVICE, ON_A_NODE_DRAWN_IN_SOFTWARE] {
            let failed = judged(software);
            assert_eq!(failed.verdict, Verdict::Failed, "{failed:?}");
            assert!(
                failed
                    .measures
                    .iter()
                    .all(|measure| measure.name != "render-node-minor"),
                "{failed:?}"
            );
        }
        let silent = judged("<3>the compositor could not start: no display\n");
        assert_eq!(silent.verdict, Verdict::Invalid, "{silent:?}");
        assert!(
            silent.evidence[0]
                .ends_with("its last lines: the compositor could not start: no display"),
            "{silent:?}"
        );
        // Lines a journal read carry no priority, and are judged the same.
        assert_eq!(
            judged(&ON_THE_GPU.replace("<6>", "")).verdict,
            Verdict::Held
        );
    }

    /// Verifies: M22.467. Technique: example. Oracle: specification.
    ///
    /// The compositor is started as a notify unit of its own, in a runtime
    /// directory of its own, its output and errors beside the harness's.
    #[test]
    fn the_compositor_is_started_headless_as_a_unit_told_ready_once_it_serves() {
        let files = files();
        assert_eq!(
            files,
            [
                "/run/atomos-hardware-harness/headless-node.out".to_owned(),
                "/run/atomos-hardware-harness/headless-node.err".to_owned()
            ]
        );
        assert_eq!(
            started(&files).join(" "),
            "systemd-run --quiet --unit=atomos-hardware-headless --property=Type=notify \
             --property=RuntimeDirectory=atomos-hardware-headless \
             --property=StandardOutput=file:/run/atomos-hardware-harness/headless-node.out \
             --property=StandardError=file:/run/atomos-hardware-harness/headless-node.err \
             /usr/lib/atomos/atomos-compositor --headless"
        );
    }

    /// Verifies: M22.467. Technique: partition. Oracle: specification.
    #[test]
    fn headless_names_its_machine_and_takes_nothing_else() {
        assert_eq!(
            read(&words(
                "--machine root@192.0.2.7 --known-hosts hosts --trend trend.jsonl"
            )),
            Ok(Headless {
                remote: Remote {
                    destination: "root@192.0.2.7".to_owned(),
                    known_hosts: Some(PathBuf::from("hosts")),
                },
                trend: Some(PathBuf::from("trend.jsonl")),
            })
        );
        assert_eq!(
            read(&[]),
            Err(Error::Missing {
                command: "headless",
                what: "--machine"
            })
        );
        for refused in ["--program harness", "gpu", "--machine a --machine b"] {
            assert!(
                matches!(
                    read(&words(refused)),
                    Err(Error::Word {
                        command: "headless",
                        ..
                    })
                ),
                "{refused}"
            );
        }
        assert_eq!(
            read(&words("--machine -oProxyCommand=x")),
            Err(Error::Machine("-oProxyCommand=x".to_owned()))
        );
        assert_eq!(
            read(&words("--trend")),
            Err(Error::NoValue("--trend".to_owned()))
        );
    }
}
