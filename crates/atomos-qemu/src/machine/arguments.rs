// SPDX-License-Identifier: Apache-2.0

//! What QEMU is told of a machine ([`Machine::arguments`]): each device in
//! its slot, every path and value said as the module's "Said as QEMU reads
//! it" says, and every socket by its name in the machine's directory.

use std::fmt::Write as _;
use std::path::Path;

use atomos_dbus::address::Address;

use super::{
    Accelerator, BLOCK, Bus, CREDENTIALS_UNDER, Card, Credential, Disk, Display, End, Error,
    Format, Forward, HANDED_PATH_LENGTH, HANDED_UNDER, HEADS, Handed, Identity, Iommu, Machine,
    Network, Node, Place, Processor, Reboot, SANDBOX, Serial, Slots, Start, Written,
};
use crate::directory::name_in;

impl Machine {
    /// What QEMU is told of its TPM (decision 0063): the socket its
    /// emulator listens on, and a TPM on the CRB interface behind it, as a
    /// PC's firmware TPM is -- nothing for a machine started without one.
    fn tpm_told(&self) -> Result<Vec<String>, Error> {
        let Some(tpm) = &self.tpm else {
            return Ok(Vec::new());
        };
        Ok(vec![
            "-chardev".to_owned(),
            format!(
                "socket,id=tpm,path={}",
                socket(&self.directory, &tpm.socket())?
            ),
            "-tpmdev".to_owned(),
            "emulator,id=tpm0,chardev=tpm".to_owned(),
            "-device".to_owned(),
            "tpm-crb,tpmdev=tpm0".to_owned(),
        ])
    }

    /// Everything QEMU is told of it, in one order: its processors and
    /// memory, its firmware and variables, its IOMMU, nothing of QEMU's own
    /// defaults or of the host's configuration, where its clock starts, its
    /// identity, its serial line, QMP,
    /// its TPM, its disks, its cards, what its firmware hands it, its ports,
    /// its screen, its sound card and its measurement's share -- each PCI
    /// device in its slot ([`Self::slots`]), every path and value said as
    /// the module says.
    ///
    /// # Errors
    ///
    /// As [`Self::slots`]; a path that is no UTF-8; a file handed to the
    /// firmware under a name it cannot be found by.
    pub fn arguments(&self) -> Result<Vec<String>, Error> {
        let slots = self.slots()?;
        let mut told = self.processor();
        told.extend([
            "-smp".to_owned(),
            self.processors.to_string(),
            "-m".to_owned(),
            self.memory_told(),
        ]);
        told.extend(self.firmware()?);
        // Its system calls filtered ([`SANDBOX`]), before anything a guest
        // can reach is said.
        told.extend(["-sandbox", SANDBOX].map(str::to_owned));
        // Its IOMMU before any PCI device: QEMU gives a device the address
        // space it reaches memory through as it makes it, and one made
        // before the IOMMU would reach memory around it.
        if self.iommu == Iommu::Intel {
            told.extend(["-device", "intel-iommu,intremap=on"].map(str::to_owned));
        }
        // Nothing QEMU would add by itself, no configuration of the host's
        // own, and no window: its screen is served on its VNC socket, drawn
        // in 3D on its render node where its card draws so, and where it has
        // monitors, they are told it over its D-Bus display's bus, before it
        // runs ([`super::Monitors`]).
        told.extend(["-nodefaults", "-no-user-config", "-display"].map(str::to_owned));
        told.push(self.display_told()?);
        if self.display.device().is_some() {
            told.extend([
                "-vnc".to_owned(),
                // Its address by its key: the first part of `-vnc` is read
                // as a key where it holds an `=`, which a path may.
                format!("vnc=unix:{}", socket(&self.directory, &self.screen)?),
            ]);
        }
        if self.start == Start::Held || self.monitors.is_some() {
            told.push("-S".to_owned());
        }
        if self.reboot == Reboot::Ends {
            told.push("-no-reboot".to_owned());
        }
        if let Some(moment) = &self.clock {
            told.extend(["-rtc".to_owned(), format!("base={moment}")]);
        }
        if let Identity::Bench { table } = &self.identity {
            told.extend([
                "-smbios".to_owned(),
                format!("file={}", quoted(table)?),
                "-smbios".to_owned(),
                "type=1,manufacturer=atomos,product=bench,version=1".to_owned(),
            ]);
        }
        // Its serial lines in the order a PC numbers its ports: QEMU gives
        // the first `-serial` the first port, `ttyS0`, the second `ttyS1`.
        told.extend([
            "-chardev".to_owned(),
            self.serial.told(&self.directory, "serial")?,
            "-serial".to_owned(),
            "chardev:serial".to_owned(),
        ]);
        if let Some(harness) = &self.harness_line {
            told.extend([
                "-chardev".to_owned(),
                harness.told(&self.directory, "harness")?,
                "-serial".to_owned(),
                "chardev:harness".to_owned(),
            ]);
        }
        if let Some(path) = &self.serial_loop {
            // The listening end first: the connecting end connects as QEMU
            // makes it, to an end already there.
            let name = socket(&self.directory, path)?;
            told.extend([
                "-chardev".to_owned(),
                format!("socket,id=loop-listening,path={name},server=on,wait=off"),
                "-serial".to_owned(),
                "chardev:loop-listening".to_owned(),
                "-chardev".to_owned(),
                format!("socket,id=loop-connecting,path={name},server=off"),
                "-serial".to_owned(),
                "chardev:loop-connecting".to_owned(),
            ]);
        }
        told.extend([
            "-chardev".to_owned(),
            format!(
                "socket,id=monitor,path={},server=on,wait=off",
                socket(&self.directory, &self.monitor)?
            ),
            "-mon".to_owned(),
            "chardev=monitor,mode=control".to_owned(),
        ]);
        told.extend(self.tpm_told()?);
        if let Some(slot) = slots.usb {
            // Before the sticks on its ports, which name it.
            told.extend([
                "-device".to_owned(),
                format!("qemu-xhci,id=usb,addr={slot:#04x}"),
            ]);
        }
        for (index, (disk, place)) in self.disks.iter().zip(&slots.disks).enumerate() {
            told.extend(disk.told(index, *place)?);
        }
        for (index, (card, slot)) in self.cards.iter().zip(&slots.cards).enumerate() {
            told.extend(card.told(index, *slot, &self.directory)?);
        }
        for handed in &self.handed {
            told.extend(handed.told()?);
        }
        for credential in &self.credentials {
            told.extend(credential.told()?);
        }
        told.extend(self.devices(&slots)?);
        Ok(told)
    }

    /// Which of QEMU's displays it has, as `-display` takes it: where its
    /// card draws in 3D, `egl-headless` on its render node, which reads
    /// each frame back into the picture its VNC server serves; where it has
    /// monitors, QEMU's D-Bus display on their bus -- by the socket's name
    /// in its directory, as a D-Bus address writes a path: escaped, so that
    /// no comma is left for QEMU to split it at; else none, its VNC server
    /// its screen's one reader.
    ///
    /// # Errors
    ///
    /// A card that draws in 3D without a render node; monitors of a screen
    /// that is no virtio GPU without 3D, none or more than its heads; a
    /// bus's socket not below its directory; a render node's path that is
    /// no UTF-8.
    fn display_told(&self) -> Result<String, Error> {
        let Some(monitors) = &self.monitors else {
            if !self.display.draws_in_3d() {
                return Ok("none".to_owned());
            }
            let node = self.render_node.as_deref().ok_or(Error::NoRenderNode)?;
            return Ok(format!("egl-headless,rendernode={}", quoted(node)?));
        };
        if self.display != Display::VirtioVga {
            return Err(Error::MonitorsNeedVirtioGpu {
                display: self.display,
            });
        }
        if !(1..=HEADS).contains(&monitors.plugged.len()) {
            return Err(Error::HeadCount {
                count: monitors.plugged.len(),
            });
        }
        let name = name_in(&self.directory, &monitors.bus)?;
        Ok(format!("dbus,addr={}", Address::of_socket(name)))
    }

    /// What QEMU is told of its ports, its watchdog, its screen, the events
    /// it keeps, its sound card and its measurement's
    /// share, each device in its slot: the devices after its disks and
    /// cards.
    fn devices(&self, slots: &Slots) -> Result<Vec<String>, Error> {
        let mut told = Vec::new();
        if let Some(slot) = slots.ports {
            told.extend([
                "-device".to_owned(),
                format!("virtio-serial-pci,addr={slot:#04x}"),
            ]);
            for (index, port) in self.ports.iter().enumerate() {
                told.extend([
                    "-chardev".to_owned(),
                    match &port.end {
                        End::Socket(path) => format!(
                            "socket,id=port{index},path={},server=on,wait=off",
                            socket(&self.directory, path)?
                        ),
                        // Appended to: a machine started again in the same
                        // directory adds its entries to its earlier starts'.
                        End::File(path) => {
                            format!("file,id=port{index},path={},append=on", quoted(path)?)
                        }
                    },
                    "-device".to_owned(),
                    format!(
                        "virtserialport,chardev=port{index},name={}",
                        escaped(&port.name)
                    ),
                ]);
            }
        }
        if let Some(slot) = slots.watchdog {
            told.extend(["-device".to_owned(), format!("i6300esb,addr={slot:#04x}")]);
        }
        if let (Some(slot), Some(device)) = (slots.display, self.display.device()) {
            // A virtio GPU with monitors has a head for each; the one
            // monitor of every other offers the mode the machine is told.
            let heads = self.monitors.as_ref().map_or_else(
                || format!(",xres={},yres={}", self.mode.0, self.mode.1),
                |monitors| format!(",max_outputs={}", monitors.plugged.len()),
            );
            told.extend([
                "-device".to_owned(),
                format!("{device}{heads},addr={slot:#04x}"),
            ]);
        }
        if let Some(traced) = &self.traced {
            // QEMU's trace events, into the file of its own messages, each
            // stamped.
            let file = traced.file.to_str().ok_or_else(|| Error::NotUnicode {
                path: traced.file.clone(),
            })?;
            for event in &traced.events {
                told.extend(["-trace".to_owned(), event.word().to_owned()]);
            }
            told.extend(["-D", file, "-msg", "timestamp=on"].map(str::to_owned));
        }
        if let Some(slot) = slots.sound {
            told.extend(
                [
                    "-audiodev",
                    "none,id=sound",
                    "-device",
                    &format!("ich9-intel-hda,addr={slot:#04x}"),
                    "-device",
                    "hda-duplex,audiodev=sound",
                ]
                .map(str::to_owned),
            );
        }
        told.extend(self.measurement_told(slots.measurement)?);
        Ok(told)
    }

    /// Its measurement's share, in the slot `slot`: the file shared as the
    /// memory behind a virtio-pmem device; nothing where it is not measured.
    fn measurement_told(&self, slot: Option<u8>) -> Result<Vec<String>, Error> {
        let (Some(measurement), Some(slot)) = (&self.measurement, slot) else {
            return Ok(Vec::new());
        };
        Ok(vec![
            "-object".to_owned(),
            format!(
                "memory-backend-file,id=measurement,share=on,mem-path={},size={}M",
                quoted(&measurement.file)?,
                measurement.size
            ),
            "-device".to_owned(),
            format!("virtio-pmem-pci,memdev=measurement,id=measurement,addr={slot:#04x}"),
        ])
    }

    /// Its memory, as `-m` takes it: in mebibytes; and where it is
    /// measured, room beyond it for one memory device -- the share, which
    /// QEMU maps above the memory the machine is given and needs a slot of
    /// that room for -- its size and no more.
    fn memory_told(&self) -> String {
        match &self.measurement {
            None => self.memory.to_string(),
            Some(measurement) => format!(
                "size={}M,slots=1,maxmem={}M",
                self.memory,
                self.memory.saturating_add(measurement.size.get())
            ),
        }
    }

    /// How its processors are given it: the accelerator, and the processor
    /// -- the newest the accelerator gives, or a model named --
    /// with a hypervisor's flag off where it is a bench, and each extension
    /// withheld off.
    fn processor(&self) -> Vec<String> {
        let bench = match self.identity {
            Identity::Bench { .. } => ",hypervisor=off",
            Identity::Virtual => "",
        };
        let (accelerator, newest): (&[&str], &str) = match self.accelerator {
            Accelerator::Kvm => (&["-accel", "kvm"], "host"),
            Accelerator::Emulated => (
                &[
                    "-accel",
                    "tcg,thread=single",
                    "-icount",
                    "shift=auto,sleep=off",
                ],
                "max",
            ),
        };
        let processor = match self.processor {
            Processor::Newest => newest,
            Processor::Model(model) => model,
        };
        let mut model = format!("{processor}{bench}");
        for extension in &self.withheld {
            model.push(',');
            model.push_str(extension.feature());
            model.push_str("=off");
        }
        let mut told: Vec<String> = accelerator.iter().map(|&word| word.to_owned()).collect();
        told.extend(["-cpu".to_owned(), model]);
        told
    }

    /// Its firmware -- the one place a machine's is chosen, so that none
    /// starts on any other (decision 0063): [`crate::SECURE_FIRMWARE`],
    /// read-only, on Q35 with the system management mode it keeps its
    /// variables in and its flash secure; and its variables, the store
    /// `crate::variables::enrolled` wrote, the second flash. The chipset
    /// offers suspend to memory (S3), as a laptop's does, said rather than
    /// left to QEMU's default: the firmware resumes by the boot script it
    /// keeps in system management mode, and a machine whose alarm wakes it
    /// from suspend is tested as it runs (decision 0138).
    fn firmware(&self) -> Result<[String; 10], Error> {
        Ok([
            "-machine".to_owned(),
            match self.iommu {
                Iommu::None => "q35,smm=on",
                // Interrupt remapping takes the interrupt controller split.
                Iommu::Intel => "q35,smm=on,kernel-irqchip=split",
            }
            .to_owned(),
            "-global".to_owned(),
            "driver=cfi.pflash01,property=secure,value=on".to_owned(),
            "-global".to_owned(),
            "ICH9-LPC.disable_s3=0".to_owned(),
            "-drive".to_owned(),
            format!(
                "if=pflash,format=raw,unit=0,readonly=on,{}",
                file(Path::new(crate::SECURE_FIRMWARE))?
            ),
            "-drive".to_owned(),
            format!("if=pflash,format=raw,unit=1,{}", file(&self.variables)?),
        ])
    }
}

impl Serial {
    /// What its character device, called `id`, is told, QEMU started in
    /// `directory`.
    fn told(&self, directory: &Path, id: &str) -> Result<String, Error> {
        Ok(match self {
            Self::Logged { log } => format!("file,id={id},path={}", quoted(log)?),
            Self::Socket {
                socket,
                log,
                listens,
            } => format!(
                "socket,id={id},path={},{},logfile={}",
                self::socket(directory, socket)?,
                if *listens {
                    "server=on,wait=off"
                } else {
                    "server=off,reconnect-ms=1000"
                },
                quoted(log)?
            ),
        })
    }
}

impl Disk {
    /// What QEMU is told of it, the `index`th disk, at `place`: the image
    /// beneath an overlay QEMU's backing file, opened read-only; a
    /// directory written back to served read-write, and one whose writes
    /// are thrown away read-only beneath the file they go to, as QEMU
    /// refuses `rw` beneath one. A recorded disk is the same beneath QEMU's
    /// `blklogwrites`, which the device writes through: its log in sectors
    /// of the disk's logical block, its superblock written after every
    /// entry, and its discards handed down rather than dropped above it, as
    /// QEMU drops a disk's by default.
    fn told(&self, index: usize, place: Place) -> Result<Vec<String>, Error> {
        // Its format's node, the protocol beneath it named under `under`:
        // `file.` beneath the drive, `file.file.` beneath the recorder.
        let node = |under: &str| -> Result<(&str, String), Error> {
            Ok(match self.format {
                Format::Qcow2 => ("qcow2", file_under(under, &self.file)?),
                Format::Raw => ("raw", file_under(under, &self.file)?),
                Format::Directory => (
                    "raw",
                    format!(
                        "{under}driver=vvfat,{under}dir={}{}",
                        quoted(&self.file)?,
                        match self.written {
                            Written::Kept | Written::Recorded { .. } => format!(",{under}rw=on"),
                            Written::Discarded => String::new(),
                        }
                    ),
                ),
            })
        };
        // A disk whose writes are kept has its format's node and its
        // file's named, so that what is done to its writes later finds them
        // (`crate::monitor::writes_failing`); one whose writes are thrown
        // away has none named, as QEMU writes to an overlay above them that
        // nothing names, and neither has a recorded one, whose format is
        // beneath the recorder: the act is refused on both.
        let drive = match &self.written {
            Written::Discarded => {
                let (format, file) = node("file.")?;
                format!("format={format},snapshot=on,{file}")
            }
            Written::Kept => {
                let (format, file) = node("file.")?;
                format!(
                    "format={format},node-name={},file.node-name={},{file}",
                    Node::Format.of(index),
                    Node::File.of(index)
                )
            }
            Written::Recorded { log } => {
                let (format, file) = node("file.file.")?;
                format!(
                    "driver=blklogwrites,discard=unmap,file.driver={format},{file},\
                     log.driver=file,log.filename={},log-sector-size={},\
                     log-super-update-interval=1",
                    quoted(log)?,
                    self.block
                )
            }
        };
        let mut controller = Vec::new();
        let mut device = match place {
            Place::Virtio(slot) => format!("virtio-blk-pci,drive=disk{index},addr={slot:#04x}"),
            Place::Nvme(slot) => format!("nvme,drive=disk{index},addr={slot:#04x}"),
            Place::Sata(port) => format!("ide-hd,drive=disk{index},bus=ide.{port}"),
            Place::Usb(port) => format!("usb-storage,drive=disk{index},bus=usb.0,port={port}"),
            Place::Scsi(slot) => {
                controller = vec![
                    "-device".to_owned(),
                    format!("virtio-scsi-pci,id=scsi{index},addr={slot:#04x}"),
                ];
                format!("scsi-hd,drive=disk{index},bus=scsi{index}.0")
            }
            // Its port's chassis the slot's number, which no other port of
            // the machine's has.
            Place::Bridged(slot) => {
                controller = vec![
                    "-device".to_owned(),
                    format!("pcie-root-port,id=port{index},chassis={slot},addr={slot:#04x}"),
                ];
                format!("virtio-blk-pci,drive=disk{index},bus=port{index}")
            }
        };
        // A recorded disk on virtio hands each request on alone: merged,
        // adjacent requests fill the most I/O vectors a request may have,
        // and the recorder's log entry adds its own two to them -- past
        // what the host's `pwritev` takes, failed as an I/O error (measured
        // on QEMU 10.0.13: an ESP's file written back in requests of 2 and
        // 254 segments, four merged into 1024).
        if matches!(self.written, Written::Recorded { .. }) && matches!(place, Place::Virtio(_)) {
            device.push_str(",request-merging=off");
        }
        if let Bus::Scsi { wwn: Some(wwn) } = self.bus {
            let _ = write!(device, ",wwn={wwn:#018x}");
        }
        if let Some(serial) = &self.serial {
            let _ = write!(device, ",serial={}", escaped(serial.as_str()));
        }
        if let Some(order) = self.boot_order {
            let _ = write!(device, ",bootindex={order}");
        }
        let physical = self.physical.max(self.block);
        if self.block != BLOCK || physical != self.block {
            let block = self.block;
            let _ = write!(
                device,
                ",logical_block_size={block},physical_block_size={physical}"
            );
        }
        let mut told = vec![
            "-drive".to_owned(),
            format!("if=none,id=disk{index},{drive}"),
        ];
        told.extend(controller);
        told.extend(["-device".to_owned(), device]);
        Ok(told)
    }
}

impl Card {
    /// What QEMU is told of it, the `index`th card, in `slot`, QEMU started
    /// in `directory`.
    fn told(&self, index: usize, slot: u8, directory: &Path) -> Result<Vec<String>, Error> {
        let mut told = vec![
            "-netdev".to_owned(),
            format!("{},id=card{index}", self.network.told(directory)?),
            "-device".to_owned(),
            format!(
                "virtio-net-pci,netdev=card{index},romfile=,mac={},speed=1000,duplex=full,\
                 addr={slot:#04x}",
                self.address
            ),
        ];
        if let Some(capture) = &self.capture {
            told.extend([
                "-object".to_owned(),
                format!(
                    "filter-dump,id=capture{index},netdev=card{index},maxlen={},file={}",
                    capture.length,
                    quoted(&capture.file)?
                ),
            ]);
        }
        Ok(told)
    }
}

impl Network {
    /// What `-netdev` is told of it, but for its id, QEMU started in
    /// `directory`.
    pub(super) fn told(&self, directory: &Path) -> Result<String, Error> {
        Ok(match self {
            Self::Stream {
                socket: wire,
                listens,
            } => format!(
                "stream,server={},addr.type=unix,addr.path={}",
                if *listens { "on" } else { "off" },
                socket(directory, wire)?
            ),
            Self::Datagram { local, remote } => format!(
                "dgram,local.type=unix,local.path={},remote.type=unix,remote.path={}",
                socket(directory, local)?,
                socket(directory, remote)?
            ),
            Self::User { forwards, address } => {
                let mut option = "user,ipv6=off".to_owned();
                if let Some(address) = address {
                    let _ = write!(option, ",net={}", address.network());
                }
                let to = address.map(|address| address.address().to_string());
                for Forward { host, guest } in forwards {
                    let _ = write!(
                        option,
                        ",hostfwd=tcp:127.0.0.1:{host}-{}:{guest}",
                        to.as_deref().unwrap_or_default()
                    );
                }
                option
            }
        })
    }
}

impl Handed {
    /// What QEMU's firmware configuration is told of it.
    ///
    /// # Errors
    ///
    /// Its name is empty, holds a `/`, or is longer than the firmware
    /// configuration leaves it; its file's path is no UTF-8.
    fn told(&self) -> Result<[String; 2], Error> {
        if self.name.is_empty()
            || self.name.contains('/')
            || HANDED_UNDER.len() + self.name.len() > HANDED_PATH_LENGTH
        {
            return Err(Error::HandedName {
                name: self.name.clone(),
            });
        }
        Ok([
            "-fw_cfg".to_owned(),
            format!(
                "name={HANDED_UNDER}{},file={}",
                escaped(&self.name),
                quoted(&self.file)?
            ),
        ])
    }
}

impl Credential {
    /// What QEMU is told of it: an SMBIOS table of type 11, or a file of its
    /// firmware configuration.
    ///
    /// # Errors
    ///
    /// Its file's path is no UTF-8; or, handed through the firmware
    /// configuration, its name is empty, holds a `/`, or is longer than the
    /// firmware configuration leaves it.
    fn told(&self) -> Result<[String; 2], Error> {
        Ok(match self {
            Self::File(file) => [
                "-smbios".to_owned(),
                format!("type=11,path={}", quoted(file)?),
            ],
            Self::Value { name, value } => [
                "-smbios".to_owned(),
                format!(
                    "type=11,value=io.systemd.credential:{}",
                    escaped(&format!("{name}={value}"))
                ),
            ],
            Self::Configured { name, value } => {
                if name.is_empty()
                    || name.contains('/')
                    || CREDENTIALS_UNDER.len() + name.len() > HANDED_PATH_LENGTH
                {
                    return Err(Error::CredentialName { name: name.clone() });
                }
                [
                    "-fw_cfg".to_owned(),
                    format!(
                        "name={CREDENTIALS_UNDER}{},string={}",
                        escaped(name),
                        escaped(value)
                    ),
                ]
            }
        })
    }
}

/// A file a disk or a flash is, as the block layer's structured options
/// name it: the protocol said, so that nothing of the path is read for one.
fn file(path: &Path) -> Result<String, Error> {
    file_under("file.", path)
}

/// [`file`], the protocol's node named under `under`, as a node beneath
/// another names its child: `file.` beneath a drive, `file.file.` beneath
/// a format beneath a drive.
fn file_under(under: &str, path: &Path) -> Result<String, Error> {
    Ok(format!(
        "{under}driver=file,{under}filename={}",
        quoted(path)?
    ))
}

/// A path as QEMU takes it in an option's value: a comma in it written
/// twice, since one ends the value.
///
/// # Errors
///
/// It is no UTF-8.
pub(super) fn quoted(path: &Path) -> Result<String, Error> {
    path.to_str().map(escaped).ok_or_else(|| Error::NotUnicode {
        path: path.to_owned(),
    })
}

/// A socket as QEMU, started in `directory`, takes it: its name there,
/// quoted.
///
/// # Errors
///
/// It is not below `directory`, its name is longer than an address holds,
/// or it is no UTF-8.
fn socket(directory: &Path, socket: &Path) -> Result<String, Error> {
    name_in(directory, socket)?
        .to_str()
        .map(escaped)
        .ok_or_else(|| Error::NotUnicode {
            path: socket.to_owned(),
        })
}

/// A value as QEMU takes it in an option: each comma written twice.
fn escaped(value: &str) -> String {
    value.replace(',', ",,")
}
