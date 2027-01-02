// SPDX-License-Identifier: Apache-2.0

//! A settings file checked alone (Q-052, Q-119): `atomos validate
//! --settings <file>` with no configuration named reads each file and says
//! what it binds -- the shape of the machine, its bonds, the adapters its
//! sockets name by hardware address and where each was found, its networks
//! and its pools -- rather than the file's own text.

use atomos_gettext::Message;
use atomos_settings::Settings;

/// A count of a pool's disks.
const DISKS: Message = Message::counted("%s disk", "%s disks");

/// What [`check`] says it checked: the file, and no configuration.
pub(crate) const ALONE: &str = "the settings file alone; name a configuration to check it against";

/// `atomos validate --settings <file>` with no configuration named, in a
/// project's directory too: read a settings file and say what it binds --
/// and that it was checked alone ([`ALONE`]). A configuration named with
/// it is bound by it as the build binds it ([`crate::machine::bound`]),
/// which `validate` does instead.
///
/// What it says is the shape of the machine rather than the file's own text:
/// somebody checking a file they wrote by hand wants to know what it *means*,
/// and the file is right there to read.
///
/// # Errors
///
/// `--expectations` or `--plan` asked (`shown`), which a file alone has
/// neither of; a file that does not read or contradicts itself.
pub(crate) fn check(
    path: &std::path::Path,
    (expectations, plan): (bool, bool),
    output: &atomos_output::Output,
) -> Result<(), anyhow::Error> {
    anyhow::ensure!(
        !expectations && !plan,
        "--{} lists what a build of a configuration expects and does, and {} is a settings \
         file alone: name the configuration it is for",
        if expectations { "expectations" } else { "plan" },
        path.display()
    );
    let route = output.route(format!("Check {}", path.display()));
    let reading = route.add("Read settings and check them for contradictions");
    route.plan();
    let settings = route.run(reading, || crate::reading::settings_read(path, None))?;
    output.summary(&summarised(path, &settings));
    Ok(())
}

/// [`check`] of each settings file of `paths`, each by itself, as
/// `atomos validate --settings <file>...` checks them with no configuration
/// named: every file checked, whatever became of the one before, and each
/// refusal said -- the last returned, the others said before it.
///
/// # Errors
///
/// The last file's refusal, where any file is refused.
pub(crate) fn checked_each(
    paths: &[std::path::PathBuf],
    shown: (bool, bool),
    output: &atomos_output::Output,
) -> Result<(), anyhow::Error> {
    let mut refused: Vec<anyhow::Error> = paths
        .iter()
        .filter_map(|path| check(path, shown, output).err())
        .collect();
    let last = refused.pop();
    for error in &refused {
        crate::reading::failed(output, error);
    }
    last.map_or(Ok(()), Err)
}

/// What the settings `settings`, read from `path`, bind: the shape of the
/// machine, as [`check`] says it.
fn summarised(path: &std::path::Path, settings: &Settings) -> atomos_output::Summary {
    let mut summary = atomos_output::Summary::new("Settings usable");
    summary.row(["File", &path.display().to_string()]);
    summary.row(["Checked", ALONE]);
    summary.row([
        "Hostname",
        settings
            .hostname
            .as_deref()
            .unwrap_or("none: a device of a class, named by its image at boot"),
    ]);
    match &settings.layout {
        Some(layout) => summary.row(["Layout", layout.as_str()]),
        None => summary.row([
            "Layout",
            "none recorded, so no storage was installed against it",
        ]),
    };

    if !settings.bonds.is_empty() {
        summary.section("Bonds");
        let mut table = summary.table(["Bond", "Mode", "Sockets"]);
        for bond in &settings.bonds {
            table.row([
                bond.name.clone(),
                format!("{} ({})", bond.mode.word(), bond.mode.kernel()),
                bond.sockets.join(", "),
            ]);
        }
    }

    // Where each adapter a socket names by its address was found, in the
    // file's own words: its bus, and on USB the device as udev records it.
    if !settings.adapters.is_empty() {
        summary.section("Adapters");
        let mut table = summary.table(["Adapter", "Bus"]);
        for adapter in &settings.adapters {
            let bus = match &adapter.bus {
                atomos_network_plan::Found::Pci => "pci".to_owned(),
                atomos_network_plan::Found::Usb(device) => format!("usb {device}"),
            };
            table.row([adapter.adapter.to_string(), bus]);
        }
    }

    summary.section("Networks");
    if settings.networks.is_empty() {
        summary.line("none bound yet");
    }
    let mut table = summary.table(["Network", "Socket", "How"]);
    for wiring in &settings.networks {
        // The socket's own name as well, because that is what a VLAN sits on
        // and the thing somebody is usually checking.
        // A socket that carries a tagged network is named as its untagged
        // network's port, and that network is a link of its own above it
        // (`Settings::carries_vlans`) -- or a PPPoE session dialled over it,
        // which the image decides, so the row says only the name.
        let how = if wiring.tagged {
            match settings.socket_is_called(&wiring.socket) {
                Some(native) => format!(
                    "tagged, on top of {}",
                    atomos_network_plan::pppoe_port(native)
                ),
                // The socket rule's one exception, which the image decides.
                None => "tagged, on a socket with no network of its own: only PPPoE sessions \
                         may be (Q-121), which the image says"
                    .to_owned(),
            }
        } else if settings.carries_vlans(&wiring.socket) {
            format!(
                "untagged beside VLANs, on the {} named {}",
                if settings.bond(&wiring.socket).is_some() {
                    "bond"
                } else {
                    "socket"
                },
                atomos_network_plan::pppoe_port(&wiring.network)
            )
        } else if settings.bond(&wiring.socket).is_some() {
            "untagged, and the bond's device has this name".to_owned()
        } else {
            "untagged, and the socket answers to this name".to_owned()
        };
        table.row([wiring.network.clone(), wiring.socket.clone(), how]);
    }

    summary.section("Pools");
    if settings.pools.is_empty() {
        summary.line("no pool bound yet");
    }
    let mut table = summary.table(["Pool", "How", "Disks"]);
    for pool in &settings.pools {
        let how = if pool.adopt {
            "adopted, not created"
        } else {
            "created here"
        };
        table.row([
            pool.pool.clone(),
            format!("{}, {how}", DISKS.english_counted(pool.disks.len() as u64)),
            pool.disks.join(", "),
        ]);
    }
    summary
}

#[cfg(test)]
mod tests {
    use atomos_settings::Settings;

    #[test]
    fn a_settings_file_is_told_as_the_shape_of_the_machine_it_binds() {
        // Requirement: `atomos machine check` says what a file means.
        // Technique: one file with each kind of binding -- a bond with a
        // network untagged beside one tagged, a bond of one network, a
        // socket with a network untagged beside one tagged, one tagged on a
        // socket only sessions use, one untagged on a socket alone -- of
        // adapter, on PCI, on USB with a serial and without one, and of
        // pool, adopted and created; and an empty file. Oracle: the rows
        // said.
        let full = Settings::read(&format!(
            "hostname: gw\nlayout: two-disks\nbonds:\n  - name: uplink\n    sockets: \
             [52:54:00:12:34:56, 52:54:00:12:34:57]\n  - name: backup\n    sockets: \
             [52:54:00:12:34:5a, 52:54:00:12:34:5b]\nnetworks:\n  - network: lan\n    socket: \
             uplink\n    tagged: false\n  - network: guest\n    socket: uplink\n    tagged: \
             true\n  - network: stored\n    socket: backup\n    tagged: false\n  - network: \
             external\n    socket: 52:54:00:12:34:58\n    tagged: true\n  - network: dmz\n    \
             socket: 52:54:00:12:34:59\n    tagged: false\n  - network: office\n    socket: \
             52:54:00:12:34:5c\n    tagged: false\n  - network: phones\n    socket: \
             52:54:00:12:34:5c\n    tagged: true\npools:\n  - pool: data\n    disks: [S1]\n    \
             adopt: true\n  - pool: cache\n    disks: [S2, S3]\n    adopt: false\nadapters:\n{}  - \
             adapter: 52:54:00:12:34:5c\n    bus: usb\n    vendor: 0bda\n    product: \
             \"8153\"\n    serial: \"000001\"\n  - adapter: 52:54:00:12:34:59\n    bus: usb\n    \
             vendor: 0bda\n    product: \"8153\"\n",
            [
                "52:54:00:12:34:56",
                "52:54:00:12:34:57",
                "52:54:00:12:34:5a",
                "52:54:00:12:34:5b",
                "52:54:00:12:34:58",
            ]
            .map(|address| format!("  - adapter: {address}\n    bus: pci\n"))
            .concat()
        ))
        .expect("settings");
        let said = format!(
            "{:?}",
            super::summarised(std::path::Path::new("gw.settings.yaml"), &full)
        );
        for row in [
            "gw.settings.yaml",
            "two-disks",
            "lacp",
            "untagged beside VLANs, on the bond named lan_port",
            "tagged, on top of lan_port",
            "untagged, and the bond's device has this name",
            "untagged beside VLANs, on the socket named office_port",
            "tagged, on top of office_port",
            "tagged, on a socket with no network of its own: only PPPoE sessions may be",
            "untagged, and the socket answers to this name",
            "adopted, not created",
            "2 disks, created here",
            "Adapters",
            "usb 0bda:8153, serial 000001",
            "usb 0bda:8153, no serial",
        ] {
            assert!(said.contains(row), "{row:?} not told: {said}");
        }
        // An adapter found on PCI, in its section, which comes before the
        // networks that name it.
        let (_, adapters) = said.split_once("Adapters").expect("the section");
        let (adapters, _) = adapters
            .split_once("Networks")
            .expect("the networks after it");
        assert!(
            adapters.contains("52:54:00:12:34:58") && adapters.contains("\"pci\""),
            "{adapters}"
        );
        let empty = Settings::read("hostname: gw\n").expect("settings");
        let said = format!(
            "{:?}",
            super::summarised(std::path::Path::new("gw.settings.yaml"), &empty)
        );
        for row in [
            "none recorded, so no storage was installed against it",
            "none bound yet",
            "no pool bound yet",
        ] {
            assert!(said.contains(row), "{row:?} not told: {said}");
        }
        let class = Settings::read("networks: []\n").expect("settings");
        let said = format!(
            "{:?}",
            super::summarised(std::path::Path::new("desk.settings.yaml"), &class)
        );
        assert!(
            said.contains("none: a device of a class, named by its image at boot"),
            "{said}"
        );
    }
}
