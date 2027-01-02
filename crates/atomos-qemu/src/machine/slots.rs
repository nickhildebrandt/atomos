// SPDX-License-Identifier: Apache-2.0

//! Where each PCI device of a machine goes ([`Machine::slots`]), as the
//! module's "Slots" says: a device bound to a slot there, the rest in the
//! first slot free from [`FIRST_SLOT`] up or from [`LAST_SLOT`] down, and a
//! SATA disk on the chipset's next port.

use super::{
    BLOCK, Bus, DISPLAY_SLOT, Disk, Error, FIRST_SLOT, Format, Identity, LAST_SLOT, Machine,
    SATA_PORTS, Sound, USB_PORTS, Written,
};

/// A device of a machine that takes a slot, as an error names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Device {
    /// A disk, by its place among the machine's.
    Disk(usize),
    /// A card, by its place among the machine's.
    Card(usize),
    /// The controller of its virtio-serial ports.
    Ports,
    /// Its watchdog.
    Watchdog,
    /// Its sound card.
    Sound,
    /// The share its programs keep their counters in.
    Measurement,
    /// The xHCI controller its USB sticks are on.
    Usb,
}

impl std::fmt::Display for Device {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disk(index) => write!(formatter, "disk {index}"),
            Self::Card(index) => write!(formatter, "card {index}"),
            Self::Ports => formatter.write_str("the controller of its ports"),
            Self::Watchdog => formatter.write_str("its watchdog"),
            Self::Sound => formatter.write_str("its sound card"),
            Self::Measurement => formatter.write_str("its measurement's share"),
            Self::Usb => formatter.write_str("its USB controller"),
        }
    }
}

/// The slot each PCI device of a machine is in, as [`Machine::slots`]
/// places them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slots {
    /// Each disk's place, in the order of its disks.
    pub disks: Vec<Place>,
    /// Each card's, in the order of its cards.
    pub cards: Vec<u8>,
    /// The controller of its virtio-serial ports, where it has one.
    pub ports: Option<u8>,
    /// Its watchdog, where it is a bench.
    pub watchdog: Option<u8>,
    /// Its display, where it has one.
    pub display: Option<u8>,
    /// Its sound card, where it has one.
    pub sound: Option<u8>,
    /// The share of its measurement, where it is measured.
    pub measurement: Option<u8>,
    /// Its xHCI controller, where it has a USB stick.
    pub usb: Option<u8>,
}

/// Where a disk is, as the device it is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// A virtio disk of its own in the slot.
    Virtio(u8),
    /// An `NVMe` controller of its own in the slot, the file its
    /// namespace.
    Nvme(u8),
    /// On the port of the chipset's AHCI controller, from `0`.
    Sata(u8),
    /// On the USB 2 port of the xHCI controller, from `1`.
    Usb(u8),
    /// On a virtio-scsi controller of its own in the slot.
    Scsi(u8),
    /// A virtio disk behind a `PCIe` root port of its own in the slot, on
    /// the port's bus.
    Bridged(u8),
}

impl Place {
    /// The slot of the first bus it takes, where it takes one.
    #[must_use]
    pub fn slot(self) -> Option<u8> {
        match self {
            Self::Virtio(slot) | Self::Nvme(slot) | Self::Scsi(slot) | Self::Bridged(slot) => {
                Some(slot)
            }
            Self::Sata(_) | Self::Usb(_) => None,
        }
    }
}

impl Machine {
    /// Where each of its devices goes, as the module says: a device bound
    /// to a slot there; the rest in the first slot free from
    /// [`FIRST_SLOT`] up, its disks before its cards; its ports'
    /// controller, its watchdog, its sound card, its measurement's share and
    /// its xHCI controller from [`LAST_SLOT`] down; and a SATA disk on the
    /// chipset's next port, a USB stick on the xHCI controller's.
    ///
    /// # Errors
    ///
    /// A device bound outside the slots a device may be bound to, or to the
    /// slot of another; a SATA disk or a USB stick bound to a slot; no slot
    /// left for a device; more SATA disks or USB sticks than their
    /// controller has ports; an `NVMe` disk without a serial; a SATA disk or
    /// a directory of 4096-byte sectors; a physical block QEMU takes for no
    /// disk.
    pub fn slots(&self) -> Result<Slots, Error> {
        let on = |bus: Bus| self.disks.iter().filter(|disk| disk.bus == bus).count();
        let sata = on(Bus::Sata);
        if sata > SATA_PORTS {
            return Err(Error::Ports { disks: sata });
        }
        let usb = on(Bus::Usb) + on(Bus::UsbRemovable);
        if usb > USB_PORTS {
            return Err(Error::UsbPorts { disks: usb });
        }
        let mut taken = Taken([None; 32]);
        for (index, disk) in self.disks.iter().enumerate() {
            fitting(index, disk)?;
            match (disk.bus, disk.slot) {
                (_, None) => {}
                (Bus::Sata | Bus::Usb | Bus::UsbRemovable, Some(slot)) => {
                    return Err(Error::Unslotted { disk: index, slot });
                }
                (Bus::Virtio | Bus::Nvme | Bus::Scsi { .. } | Bus::Bridged, Some(slot)) => {
                    taken.bind(Device::Disk(index), slot)?;
                }
            }
        }
        for (index, card) in self.cards.iter().enumerate() {
            if let Some(slot) = card.slot {
                taken.bind(Device::Card(index), slot)?;
            }
        }
        let (mut port, mut stick) = (0, 0);
        let mut disks = Vec::with_capacity(self.disks.len());
        for (index, disk) in self.disks.iter().enumerate() {
            disks.push(match disk.bus {
                Bus::Sata => {
                    port += 1;
                    Place::Sata(port - 1)
                }
                Bus::Usb | Bus::UsbRemovable => {
                    stick += 1;
                    Place::Usb(stick)
                }
                Bus::Virtio => Place::Virtio(taken.placed(Device::Disk(index), disk.slot)?),
                Bus::Nvme => Place::Nvme(taken.placed(Device::Disk(index), disk.slot)?),
                Bus::Scsi { .. } => Place::Scsi(taken.placed(Device::Disk(index), disk.slot)?),
                Bus::Bridged => Place::Bridged(taken.placed(Device::Disk(index), disk.slot)?),
            });
        }
        let cards = self
            .cards
            .iter()
            .enumerate()
            .map(|(index, card)| taken.placed(Device::Card(index), card.slot))
            .collect::<Result<Vec<u8>, Error>>()?;
        let ports = if self.ports.is_empty() {
            None
        } else {
            Some(taken.highest(Device::Ports)?)
        };
        let watchdog = match self.identity {
            Identity::Bench { .. } => Some(taken.highest(Device::Watchdog)?),
            Identity::Virtual => None,
        };
        let sound = match self.sound {
            Sound::Hda => Some(taken.highest(Device::Sound)?),
            Sound::None => None,
        };
        let measurement = match self.measurement {
            Some(_) => Some(taken.highest(Device::Measurement)?),
            None => None,
        };
        let usb = if usb == 0 {
            None
        } else {
            Some(taken.highest(Device::Usb)?)
        };
        Ok(Slots {
            disks,
            cards,
            ports,
            watchdog,
            display: self.display.device().map(|_| DISPLAY_SLOT),
            sound,
            measurement,
            usb,
        })
    }
}

/// Whether the disk at `index` can be given to QEMU at all, wherever it
/// goes: an `NVMe` disk has a serial, its sectors, logical and physical,
/// are sizes QEMU takes, and a recorded one is on a bus whose device hands
/// the block layer what the guest made durable.
///
/// # Errors
///
/// An `NVMe` disk without a serial; a logical block that is no power of
/// two from 512 bytes to 32 KiB, or a physical one past 32 KiB; a SATA
/// disk or a directory of other sectors than 512 bytes; a recorded disk on
/// SATA or `NVMe`.
fn fitting(index: usize, disk: &Disk) -> Result<(), Error> {
    if disk.bus == Bus::Nvme && disk.serial.is_none() {
        return Err(Error::Unnumbered { disk: index });
    }
    let block = disk.block;
    if !block.is_power_of_two() || !(BLOCK..=32 << 10).contains(&block) {
        return Err(Error::Block { disk: index, block });
    }
    let physical = disk.physical;
    if !physical.is_power_of_two() || physical > 32 << 10 {
        return Err(Error::Physical {
            disk: index,
            physical,
        });
    }
    if disk.bus == Bus::Sata && block != BLOCK {
        return Err(Error::LargeSectors { disk: index, block });
    }
    if disk.format == Format::Directory && block != BLOCK {
        return Err(Error::DirectorySectors { disk: index, block });
    }
    if matches!(disk.written, Written::Recorded { .. }) && matches!(disk.bus, Bus::Sata | Bus::Nvme)
    {
        return Err(Error::RecordedUnfaithfully {
            disk: index,
            bus: disk.bus,
        });
    }
    Ok(())
}

/// The slots of the first bus, each with the device in it.
struct Taken([Option<Device>; 32]);

impl Taken {
    /// `device` bound to `slot`.
    ///
    /// # Errors
    ///
    /// The slot is no device's ([`Error::Outside`]), or another's already
    /// ([`Error::Shared`]).
    fn bind(&mut self, device: Device, slot: u8) -> Result<(), Error> {
        if !(FIRST_SLOT..=LAST_SLOT).contains(&slot) {
            return Err(Error::Outside { device, slot });
        }
        if let Some(first) = self.0[usize::from(slot)] {
            return Err(Error::Shared {
                first,
                second: device,
                slot,
            });
        }
        self.0[usize::from(slot)] = Some(device);
        Ok(())
    }

    /// The slot of `device`: the one it is `bound` to, taken already, or
    /// the first free from [`FIRST_SLOT`] up.
    fn placed(&mut self, device: Device, bound: Option<u8>) -> Result<u8, Error> {
        match bound {
            Some(slot) => Ok(slot),
            None => self.first(FIRST_SLOT..=LAST_SLOT, device),
        }
    }

    /// The first slot free from [`LAST_SLOT`] down, taken for `device`.
    fn highest(&mut self, device: Device) -> Result<u8, Error> {
        self.first((FIRST_SLOT..=LAST_SLOT).rev(), device)
    }

    /// The first slot of `order` free, taken for `device`.
    ///
    /// # Errors
    ///
    /// Every one is taken: [`Error::Full`], naming `device`.
    fn first(&mut self, mut order: impl Iterator<Item = u8>, device: Device) -> Result<u8, Error> {
        let slot = order
            .find(|slot| self.0[usize::from(*slot)].is_none())
            .ok_or(Error::Full { device })?;
        self.0[usize::from(slot)] = Some(device);
        Ok(slot)
    }
}
