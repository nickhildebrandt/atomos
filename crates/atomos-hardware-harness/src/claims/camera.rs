// SPDX-License-Identifier: Apache-2.0

//! `camera`: the machine's camera is there and bound to its driver (the
//! rulebook's R22.22; roadmap M22.33's UVC case; decision 0263).
//!
//! Every V4L2 node of `/sys/class/video4linux` is read: its name, the
//! driver its device is bound to, its index -- a UVC function's capture
//! node is index 0, its metadata node index 1 -- and, for a USB camera, the
//! vendor and product of its device. The claim holds when a capture node
//! is bound to a driver. The test laptop's camera is a USB one, an "HP HD
//! Camera" (0408:534c) on `uvcvideo`, not the IPU6 sensor the brief named.
//!
//! Frames are not asked: the atomos Desktop takes them only through the
//! Camera portal and PipeWire (R22.22, decision 0223), which the camera's
//! path rows measure (roadmap M22.91 to M22.93).

use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

use crate::command::Settings;
use crate::machine::Machine;

/// The claim's word.
pub const CLAIM: &str = "camera";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 4] = ["R22.22", "M22.33", "0223", "0263"];

/// Where the kernel lists its V4L2 nodes.
pub const NODES: &str = "/sys/class/video4linux";

/// One V4L2 node.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Node {
    /// `videoN`.
    name: String,
    /// What the driver calls the device.
    label: String,
    /// The driver bound, if any.
    driver: Option<String>,
    /// The node's index within its device.
    index: Option<i64>,
    /// `vendor:product`, for a USB device.
    usb: Option<String>,
}

/// The machine's V4L2 nodes.
fn nodes(machine: &Machine) -> Vec<Node> {
    machine
        .names(NODES)
        .into_iter()
        .map(|name| {
            let file = |file: &str| format!("{NODES}/{name}/{file}");
            let usb_id = |file: &str| {
                machine
                    .text(&format!("{NODES}/{name}/device/../{file}"))
                    .map(|id| id.trim().to_owned())
                    .ok()
            };
            Node {
                label: machine
                    .text(&file("name"))
                    .map_or_default(|label| label.trim().to_owned()),
                driver: std::fs::read_link(machine.path(&file("device/driver")))
                    .ok()
                    .and_then(|driver| {
                        driver
                            .file_name()
                            .map(|name| name.to_string_lossy().into_owned())
                    }),
                index: machine.integer(&file("index")).ok(),
                usb: usb_id("idVendor")
                    .zip(usb_id("idProduct"))
                    .map(|(vendor, product)| format!("{vendor}:{product}")),
                name,
            }
        })
        .collect()
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, _settings: &Settings) -> Conclusion {
    let nodes = nodes(machine);
    let capturing = nodes
        .iter()
        .filter(|node| node.index == Some(0) && node.driver.is_some())
        .count();
    let mut evidence: Vec<String> = nodes
        .iter()
        .map(|node| {
            format!(
                "{}: {:?}, index {}, driver {}, USB {}",
                node.name,
                node.label,
                node.index
                    .map_or_else(|| "unknown".to_owned(), |index| index.to_string()),
                node.driver.as_deref().unwrap_or("none"),
                node.usb.as_deref().unwrap_or("none")
            )
        })
        .collect();
    let verdict = if capturing > 0 {
        Verdict::Held
    } else {
        evidence.push("no capture node is bound to a driver".to_owned());
        Verdict::Failed
    };
    evidence.push(
        "frames are not asked: the desktop takes them through the Camera portal and PipeWire alone (R22.22), measured by the camera's path rows".to_owned(),
    );
    Conclusion {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict,
        measures: vec![
            Measure::new(
                "capture-nodes",
                i64::try_from(capturing).unwrap_or(i64::MAX),
                Unit::Count,
            ),
            Measure::new(
                "nodes",
                i64::try_from(nodes.len()).unwrap_or(i64::MAX),
                Unit::Count,
            ),
        ],
        evidence,
    }
}

#[cfg(test)]
mod tests {
    use atomos_test_record::Verdict;

    use super::{NODES, run};
    use crate::command::Settings;
    use crate::machine::Machine;

    /// A USB camera laid out as the kernel shows one: the interface's
    /// directory under its device's, holding the ids, with the driver
    /// linked.
    fn camera(machine: &Machine, node: &str, index: &str, driver: Option<&str>) {
        let interface = machine.path("/sys/devices/usb3/3-1/3-1:1.0");
        std::fs::create_dir_all(&interface).expect("laid out");
        std::fs::create_dir_all(machine.path("/sys/bus/usb/drivers/uvcvideo")).expect("laid out");
        machine
            .write("/sys/devices/usb3/3-1/idVendor", "0408\n")
            .expect("written");
        machine
            .write("/sys/devices/usb3/3-1/idProduct", "534c\n")
            .expect("written");
        if let Some(driver) = driver {
            let link = interface.join("driver");
            if !link.exists() {
                std::os::unix::fs::symlink(
                    machine.path(&format!("/sys/bus/usb/drivers/{driver}")),
                    link,
                )
                .expect("linked");
            }
        }
        let directory = machine.path(&format!("{NODES}/{node}"));
        std::fs::create_dir_all(&directory).expect("laid out");
        std::os::unix::fs::symlink(&interface, directory.join("device")).expect("linked");
        machine
            .write(
                &format!("{NODES}/{node}/name"),
                "HP HD Camera: HP HD Camera\n",
            )
            .expect("written");
        machine
            .write(&format!("{NODES}/{node}/index"), index)
            .expect("written");
    }

    #[test]
    fn a_bound_capture_node_holds_and_every_node_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        camera(&machine, "video0", "0\n", Some("uvcvideo"));
        camera(&machine, "video1", "1\n", Some("uvcvideo"));
        let record = run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Held);
        assert_eq!(record.measures[0].value, 1);
        assert_eq!(record.measures[1].value, 2);
        assert_eq!(
            record.evidence[0],
            "video0: \"HP HD Camera: HP HD Camera\", index 0, driver uvcvideo, USB 0408:534c"
        );
    }

    #[test]
    fn a_machine_without_a_bound_capture_node_fails() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        camera(&machine, "video0", "1\n", None);
        std::fs::create_dir_all(machine.path(&format!("{NODES}/video9"))).expect("laid out");
        let record = run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record
                .evidence
                .contains(&"video9: \"\", index unknown, driver none, USB none".to_owned())
        );
        assert!(
            record
                .evidence
                .contains(&"no capture node is bound to a driver".to_owned())
        );
    }
}
