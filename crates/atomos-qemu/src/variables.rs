// SPDX-License-Identifier: Apache-2.0

//! The variable store OVMF starts with, read and written: the firmware
//! volume Debian's `OVMF_VARS_4M.fd` is, and the same store with a
//! project's Secure Boot certificate enrolled (roadmap M0.47, [decision
//! 0062](../../../docs/decisions/0062-an-ovmf-variable-store-of-our-own.md)).
//!
//! ## The layout, as edk2 writes it
//!
//! A firmware volume (`EFI_FIRMWARE_VOLUME_HEADER`): sixteen bytes of
//! noughts, the GUID of non-volatile data, the volume's length, `_FVH`, its
//! attributes, the header's length and checksum, and a map of its blocks
//! ending in a pair of noughts. Behind it the variable store
//! (`VARIABLE_STORE_HEADER`): the GUID of authenticated variables, its size,
//! `0x5a` for formatted and `0xfe` for healthy. In the store, one variable
//! after the other (`AUTHENTICATED_VARIABLE_HEADER`), each four-byte aligned
//! and padded with erased flash, `0xff`: `0x55aa`, its state, its
//! attributes, a monotonic count, a time stamp, a public key's index, the
//! sizes of its name and its data, its vendor's GUID, its name in UTF-16
//! with a nought at its end, and its data. The first place that does not
//! start with `0x55aa` ends the variables, and erased flash fills the store
//! up. What follows the store -- the fault-tolerant write's working block
//! and its spare -- is not the store's, and is carried over as it is.
//!
//! ## Enrolled without an update
//!
//! The firmware keeps its variables where only its system management mode
//! writes them, and believes what is there: edk2's `AuthVariableLib`, as
//! it starts, takes a PK in the store for user mode and reads
//! `SecureBootEnable`, and verifies no signature and no time stamp of what
//! it finds. So PK, KEK and db are written straight into the store, as
//! virt-firmware writes Fedora's and RHEL's, with no signed update to make
//! them: a signature list of one certificate each -- PK's and KEK's of keys
//! of their own ([`Enrolment`]), and in db one for each certificate it
//! allows -- under the attributes the firmware gives them, with a time stamp of noughts -- the earliest there
//! is, so that any signed update after it is newer, and the same bytes for
//! the same certificate (§13).
//!
//! ## A variable of no authenticated kind
//!
//! A boot entry and the boot order are written the same way, with no update
//! at all ([`Store::set`]): what the firmware's boot manager reads as it
//! starts, as edk2 keeps such a variable in a store of authenticated ones --
//! its monotonic count, time stamp and public key's index noughts. So the
//! firmware `atomos test` starts a disk installed beside another system in
//! carries the boot entry `atomos install --beside` writes into a machine's
//! (decision 0061).
//!
//! Nothing here reads a file: [`read`] takes bytes and [`Store::bytes`]
//! gives them, and whoever starts the firmware writes them where QEMU
//! finds them.

/// What a variable that is written straight into the store, as PK, KEK and
/// db are, is stamped with: `EFI_TIME` all noughts, the earliest there is.
const UNSTAMPED: [u8; 16] = [0; 16];

/// A GUID, held in the byte order the firmware writes it in: its first
/// three groups little-endian, the rest as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guid([u8; 16]);

impl Guid {
    /// The GUID written `first-second-third-rest`, in its groups.
    #[must_use]
    pub const fn new(first: u32, second: u16, third: u16, rest: [u8; 8]) -> Self {
        let first = first.to_le_bytes();
        let second = second.to_le_bytes();
        let third = third.to_le_bytes();
        Self([
            first[0], first[1], first[2], first[3], second[0], second[1], third[0], third[1],
            rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7],
        ])
    }

    /// Its sixteen bytes, as the firmware writes them.
    #[must_use]
    pub const fn bytes(&self) -> [u8; 16] {
        self.0
    }
}

/// `EFI_SYSTEM_NV_DATA_FV_GUID`: the file system of a volume of
/// non-volatile data.
const NON_VOLATILE_DATA: Guid = Guid::new(
    0xfff1_2b8d,
    0x7696,
    0x4c8b,
    [0xa9, 0x85, 0x27, 0x47, 0x07, 0x5b, 0x4f, 0x50],
);

/// `gEfiAuthenticatedVariableGuid`: a store whose variables carry a
/// monotonic count, a time stamp and a public key's index.
const AUTHENTICATED: Guid = Guid::new(
    0xaaf3_2c78,
    0x947b,
    0x439a,
    [0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92],
);

/// `EFI_GLOBAL_VARIABLE`: the vendor of PK and KEK, and of the boot entries
/// and the boot order.
pub const GLOBAL_VARIABLE: Guid = Guid::new(
    0x8be4_df61,
    0x93ca,
    0x11d2,
    [0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c],
);

/// `EFI_IMAGE_SECURITY_DATABASE_GUID`: the vendor of db and dbx.
pub const IMAGE_SECURITY_DATABASE: Guid = Guid::new(
    0xd719_b2cb,
    0x3d3a,
    0x4596,
    [0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f],
);

/// `EFI_SECURE_BOOT_ENABLE_DISABLE`: edk2's vendor of `SecureBootEnable`.
pub const SECURE_BOOT_ENABLE_DISABLE: Guid = Guid::new(
    0xf0a3_0bc7,
    0xaf08,
    0x4556,
    [0x99, 0xc4, 0x00, 0x10, 0x09, 0xc9, 0x3a, 0x44],
);

/// `EFI_CUSTOM_MODE_ENABLE_GUID`: edk2's vendor of `CustomMode`.
pub const CUSTOM_MODE_ENABLE: Guid = Guid::new(
    0xc076_ec0c,
    0x7028,
    0x4399,
    [0xa0, 0x72, 0x71, 0xee, 0x5c, 0x44, 0x8b, 0x9f],
);

/// `EFI_CERT_X509_GUID`: a signature list of one X.509 certificate, DER.
pub const CERTIFICATE_X509: Guid = Guid::new(
    0xa5c0_59a1,
    0x94e4,
    0x4aa7,
    [0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72],
);

/// systemd-boot's vendor (`LOADER_GUID`): of the variables it says what it
/// started by and is told what to start by, `LoaderEntryOneShot` among them.
pub const LOADER: Guid = Guid::new(
    0x4a67_b082,
    0x0a4c,
    0x41cf,
    [0xb6, 0xc7, 0x44, 0x0b, 0x29, 0xbb, 0x8c, 0x4f],
);

/// Who a certificate atomos enrols is listed as owned by
/// (`SignatureOwner`): a GUID of atomos's own, drawn once.
pub const OWNER: Guid = Guid::new(
    0xdafb_be90,
    0x71d4,
    0x416a,
    [0xb1, 0x37, 0xea, 0xad, 0x32, 0xc6, 0x9b, 0x3c],
);

/// `EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS`: a setting
/// of the firmware's own, `SecureBootEnable` and `CustomMode`.
pub const SETTING: u32 = 0x03;

/// [`SETTING`] and `EFI_VARIABLE_RUNTIME_ACCESS`: a boot entry and the boot
/// order, which the operating system reads and writes too ([`Store::set`]).
pub const BOOT: u32 = 0x07;

/// [`SETTING`], `EFI_VARIABLE_RUNTIME_ACCESS` and
/// `EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS`: PK, KEK and db,
/// which the operating system reads and only a signed update writes.
pub const AUTHENTICATED_KEYS: u32 = 0x27;

/// How many bytes a volume's header has before its map of blocks.
const VOLUME_HEADER: usize = 56;

/// How many bytes the variable store's header has.
const STORE_HEADER: usize = 28;

/// How many bytes a variable's header has.
const VARIABLE_HEADER: usize = 60;

/// What starts a variable.
const START: [u8; 2] = [0xaa, 0x55];

/// Erased flash.
const ERASED: u8 = 0xff;

/// A store that is formatted, and one that is healthy.
const FORMATTED: u8 = 0x5a;
const HEALTHY: u8 = 0xfe;

/// Why bytes are no variable store, or a store has no room.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bytes are not a store as edk2 writes one.
    #[error("not an OVMF variable store: at byte {at}, {what}")]
    Malformed {
        /// Where, from the start of the volume.
        at: usize,
        /// What is wrong there.
        what: &'static str,
    },

    /// The store has no room for what is to be written into it.
    #[error(
        "the variable store holds {room} bytes of variables, and what is to be written into it \
         takes {needed}"
    )]
    Full {
        /// How many bytes its variables would take.
        needed: usize,
        /// How many it holds.
        room: usize,
    },
}

/// Where a variable is in the life edk2 gives it: each step clears bits of
/// the byte before, as flash can be written without being erased.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Its header written and nothing after it: a write cut short
    /// (`VAR_HEADER_VALID_ONLY`).
    Unfinished,
    /// Written whole, and the variable's value (`VAR_ADDED`).
    Added,
    /// Written whole and being replaced by a copy after it
    /// (`VAR_IN_DELETED_TRANSITION`): the value while that copy is not added.
    Replacing,
    /// Deleted (`VAR_DELETED`).
    Deleted,
    /// Replaced by a copy after it, and deleted.
    Replaced,
}

impl State {
    /// The byte edk2 writes for it.
    const fn byte(self) -> u8 {
        match self {
            Self::Unfinished => 0x7f,
            Self::Added => 0x3f,
            Self::Replacing => 0x3e,
            Self::Deleted => 0x3d,
            Self::Replaced => 0x3c,
        }
    }

    /// The state `byte` says, where it says one.
    const fn of(byte: u8) -> Option<Self> {
        match byte {
            0x7f => Some(Self::Unfinished),
            0x3f => Some(Self::Added),
            0x3e => Some(Self::Replacing),
            0x3d => Some(Self::Deleted),
            0x3c => Some(Self::Replaced),
            _ => None,
        }
    }
}

/// One variable, as the store holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variable {
    /// Its name.
    pub name: String,
    /// Its vendor's GUID: a name is a variable's together with it.
    pub vendor: Guid,
    /// `EFI_VARIABLE_*`, or-ed.
    pub attributes: u32,
    /// Where it is in its life.
    pub state: State,
    /// Its monotonic count, which a count-based authenticated variable
    /// carries.
    pub count: u64,
    /// The `EFI_TIME` of its last authenticated update, as the store holds it.
    pub timestamp: [u8; 16],
    /// The index of the public key in `certdb` that wrote it.
    pub key_index: u32,
    /// Its value.
    pub data: Vec<u8>,
}

impl Variable {
    /// A variable written straight into the store: added, unstamped.
    fn written(name: &str, vendor: Guid, attributes: u32, data: Vec<u8>) -> Self {
        Self {
            name: name.to_owned(),
            vendor,
            attributes,
            state: State::Added,
            count: 0,
            timestamp: UNSTAMPED,
            key_index: 0,
            data,
        }
    }

    /// How many bytes it takes in the store, its padding with them.
    fn footprint(&self) -> usize {
        aligned(VARIABLE_HEADER + name_size(&self.name) + self.data.len())
    }
}

/// What a firmware starting from a store does about Secure Boot, as edk2's
/// `AuthVariableLib` decides it when it starts (UEFI 2.10, section 32.3):
/// a platform key in the store is user mode, `SetupMode` 0, and none is
/// setup mode, `SetupMode` 1; in user mode it enforces Secure Boot,
/// `SecureBoot` 1, unless `SecureBootEnable` says it is switched off -- a
/// store without that variable gets it written as enabled in user mode, as
/// disabled in setup mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureBoot {
    /// No platform key: the firmware starts whatever it is given.
    SetupMode,
    /// A platform key, and Secure Boot switched off by `SecureBootEnable`
    /// 0, as a machine's owner may leave it: user mode, enforcing nothing.
    SwitchedOff,
    /// A platform key, and Secure Boot not switched off: the firmware starts
    /// only what db allows.
    Enforced,
}

/// A variable store: the volume around it, its variables, and what follows
/// it, each as they were read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Store {
    /// The volume's header and its map of blocks, checksum and all.
    volume: Vec<u8>,
    /// The store's size, its header with it.
    size: usize,
    variables: Vec<Variable>,
    /// What follows the store in the volume.
    rest: Vec<u8>,
}

impl Store {
    /// Its variables, in the order they are in the store.
    #[must_use]
    pub fn variables(&self) -> &[Variable] {
        &self.variables
    }

    /// The value the firmware reads for `name` of `vendor`: the copy added,
    /// or the one being replaced where no copy is added yet.
    #[must_use]
    pub fn find(&self, name: &str, vendor: Guid) -> Option<&Variable> {
        let named = |state| {
            self.variables.iter().find(|variable| {
                variable.state == state && variable.name == name && variable.vendor == vendor
            })
        };
        named(State::Added).or_else(|| named(State::Replacing))
    }

    /// What the firmware does about Secure Boot as it starts from this
    /// store ([`SecureBoot`]): the platform key and `SecureBootEnable` it
    /// reads, as [`Self::find`] reads them. A platform key with no data is
    /// none: what a deletion of it writes.
    #[must_use]
    pub fn secure_boot(&self) -> SecureBoot {
        let keyed = self
            .find("PK", GLOBAL_VARIABLE)
            .is_some_and(|key| !key.data.is_empty());
        let switched_off = self
            .find("SecureBootEnable", SECURE_BOOT_ENABLE_DISABLE)
            .is_some_and(|enable| enable.data.first() != Some(&1));
        match (keyed, switched_off) {
            (false, _) => SecureBoot::SetupMode,
            (true, true) => SecureBoot::SwitchedOff,
            (true, false) => SecureBoot::Enforced,
        }
    }

    /// `enrolment`'s certificates enrolled -- its platform key as PK, its
    /// key exchange key as KEK, and each certificate it allows in db, in its
    /// order -- and Secure Boot on: `SecureBootEnable` 1 and `CustomMode` 0,
    /// as edk2 keeps them in user mode. Every copy of those five that was in
    /// the store before is taken out of it.
    ///
    /// # Errors
    ///
    /// [`Error::Full`] where the store has no room for them; it is left as
    /// it was.
    pub fn enrol(&mut self, enrolment: &Enrolment<'_>) -> Result<(), Error> {
        let allowed: Vec<u8> = enrolment
            .db
            .iter()
            .copied()
            .flat_map(signature_list)
            .collect();
        let enrolled = [
            Variable::written(
                "PK",
                GLOBAL_VARIABLE,
                AUTHENTICATED_KEYS,
                signature_list(enrolment.pk),
            ),
            Variable::written(
                "KEK",
                GLOBAL_VARIABLE,
                AUTHENTICATED_KEYS,
                signature_list(enrolment.kek),
            ),
            Variable::written("db", IMAGE_SECURITY_DATABASE, AUTHENTICATED_KEYS, allowed),
            Variable::written(
                "SecureBootEnable",
                SECURE_BOOT_ENABLE_DISABLE,
                SETTING,
                vec![1],
            ),
            Variable::written("CustomMode", CUSTOM_MODE_ENABLE, SETTING, vec![0]),
        ];
        self.replaced_by(enrolled.into())
    }

    /// `data` written as the variable `name` of `vendor` under
    /// `attributes`, straight into the store as the firmware itself writes
    /// a variable of no authenticated kind -- a boot entry, `Boot####`, and
    /// `BootOrder` (UEFI 2.10, section 3.3): added, with a monotonic count,
    /// a time stamp and a public key's index of noughts, which edk2 keeps
    /// for such a variable in a store of authenticated ones. Every copy of
    /// it that was in the store before is taken out of it.
    ///
    /// # Errors
    ///
    /// [`Error::Full`] where the store has no room for it; it is left as it
    /// was.
    pub fn set(
        &mut self,
        name: &str,
        vendor: Guid,
        attributes: u32,
        data: &[u8],
    ) -> Result<(), Error> {
        self.replaced_by(vec![Variable::written(
            name,
            vendor,
            attributes,
            data.to_vec(),
        )])
    }

    /// The store with `written` added after every variable it held, and
    /// every copy of each of them it held before taken out.
    fn replaced_by(&mut self, written: Vec<Variable>) -> Result<(), Error> {
        let mut kept: Vec<Variable> = self
            .variables
            .iter()
            .filter(|variable| {
                !written
                    .iter()
                    .any(|new| new.name == variable.name && new.vendor == variable.vendor)
            })
            .cloned()
            .collect();
        kept.extend(written);
        let needed = kept.iter().map(Variable::footprint).sum();
        let room = self.size - STORE_HEADER;
        if needed > room {
            return Err(Error::Full { needed, room });
        }
        self.variables = kept;
        Ok(())
    }

    /// The volume, as the firmware reads it: the bytes it was read from,
    /// where nothing was changed.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let start = self.volume.len();
        let mut volume = self.volume.clone();
        volume.extend(AUTHENTICATED.bytes());
        volume.extend(size_field(self.size).to_le_bytes());
        volume.extend([FORMATTED, HEALTHY, 0, 0, 0, 0, 0, 0]);
        for variable in &self.variables {
            written(variable, &mut volume);
        }
        volume.resize(start + self.size, ERASED);
        volume.extend(&self.rest);
        volume
    }
}

/// `variable` at the end of `volume`, padded to the next four bytes.
fn written(variable: &Variable, volume: &mut Vec<u8>) {
    let name: Vec<u16> = variable.name.encode_utf16().chain([0]).collect();
    volume.extend(START);
    volume.extend([variable.state.byte(), 0]);
    volume.extend(variable.attributes.to_le_bytes());
    volume.extend(variable.count.to_le_bytes());
    volume.extend(variable.timestamp);
    volume.extend(variable.key_index.to_le_bytes());
    volume.extend(size_field(name.len() * 2).to_le_bytes());
    volume.extend(size_field(variable.data.len()).to_le_bytes());
    volume.extend(variable.vendor.bytes());
    volume.extend(name.iter().flat_map(|unit| unit.to_le_bytes()));
    volume.extend(&variable.data);
    volume.resize(aligned(volume.len()), ERASED);
}

/// A size as the store's header and a variable's write it.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a store holds only what fits in it, and its size is a u32 read from its header: \
              `read` takes no larger store, and `enrol` adds nothing that does not fit"
)]
const fn size_field(size: usize) -> u32 {
    size as u32
}

/// How many bytes `name` takes in UTF-16, its nought with it.
fn name_size(name: &str) -> usize {
    (name.encode_utf16().count() + 1) * 2
}

/// `at`, rounded up to the next four bytes.
const fn aligned(at: usize) -> usize {
    at.next_multiple_of(4)
}

/// `certificate` as an `EFI_SIGNATURE_LIST` of one: the X.509 type, the
/// list's size, no header, the signature's size, then [`OWNER`] and the
/// certificate.
fn signature_list(certificate: &[u8]) -> Vec<u8> {
    let signature = 16 + certificate.len();
    let mut list = CERTIFICATE_X509.bytes().to_vec();
    list.extend(size_field(STORE_HEADER + signature).to_le_bytes());
    list.extend(0_u32.to_le_bytes());
    list.extend(size_field(signature).to_le_bytes());
    list.extend(OWNER.bytes());
    list.extend(certificate);
    list
}

/// The certificates a firmware is enrolled with (UEFI 2.11, section 32.3):
/// X.509 certificates in DER, three keys apart -- the platform key, which
/// signs updates of KEK alone; the key exchange key, which signs updates of
/// db and dbx; and what db allows, whose keys sign what the firmware starts
/// (crypto-policy section 3.6: "PK, KEK and db separate").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Enrolment<'a> {
    /// PK's one certificate, the platform key's.
    pub pk: &'a [u8],
    /// KEK's one certificate, the key exchange key's.
    pub kek: &'a [u8],
    /// db's certificates, each a signature list of its own, in this order.
    pub db: &'a [&'a [u8]],
}

/// `blank`, a variable store as Debian's `OVMF_VARS_4M.fd` is, with
/// `enrolment` enrolled ([`Store::enrol`]).
///
/// # Errors
///
/// As [`read`] and [`Store::enrol`].
pub fn enrolled(blank: &[u8], enrolment: &Enrolment<'_>) -> Result<Vec<u8>, Error> {
    let mut store = read(blank)?;
    store.enrol(enrolment)?;
    Ok(store.bytes())
}

/// `N` bytes of `input` at `at`.
fn field<const N: usize>(input: &[u8], at: usize) -> Result<[u8; N], Error> {
    input
        .get(at..at.saturating_add(N))
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Error::Malformed {
            at,
            what: "it ends inside a header",
        })
}

/// A little-endian `u16`, `u32` or `u64` of `input` at `at`.
fn u16_at(input: &[u8], at: usize) -> Result<u16, Error> {
    field(input, at).map(u16::from_le_bytes)
}

fn u32_at(input: &[u8], at: usize) -> Result<u32, Error> {
    field(input, at).map(u32::from_le_bytes)
}

fn u64_at(input: &[u8], at: usize) -> Result<u64, Error> {
    field(input, at).map(u64::from_le_bytes)
}

/// `Ok` where `holds`, else what is wrong at `at`.
const fn checked(holds: bool, at: usize, what: &'static str) -> Result<(), Error> {
    if holds {
        Ok(())
    } else {
        Err(Error::Malformed { at, what })
    }
}

/// The variable store `input` is: a firmware volume of non-volatile data
/// holding a store of authenticated variables, as edk2 writes one.
///
/// # Errors
///
/// [`Error::Malformed`], naming where and what, for anything that is not.
pub fn read(input: &[u8]) -> Result<Store, Error> {
    let header = volume(input)?;
    let size = usize::try_from(u32_at(input, header + 16)?).unwrap_or(usize::MAX);
    checked(
        field::<16>(input, header)? == AUTHENTICATED.bytes(),
        header,
        "its store is not one of authenticated variables",
    )?;
    checked(
        size >= STORE_HEADER,
        header + 16,
        "its store is smaller than its own header",
    )?;
    checked(
        header.saturating_add(size) <= input.len(),
        header + 16,
        "its store runs past the volume",
    )?;
    checked(
        input[header + 20] == FORMATTED,
        header + 20,
        "its store is not formatted",
    )?;
    checked(
        input[header + 21] == HEALTHY,
        header + 21,
        "its store is not healthy",
    )?;
    checked(
        input[header + 22..header + STORE_HEADER] == [0; 6],
        header + 22,
        "its store's reserved bytes are not noughts",
    )?;
    let end = header + size;
    Ok(Store {
        volume: input[..header].to_vec(),
        size,
        variables: variables(input, header + STORE_HEADER, end)?,
        rest: input[end..].to_vec(),
    })
}

/// The volume's header, checked: how long it is, which is where its store
/// starts.
fn volume(input: &[u8]) -> Result<usize, Error> {
    checked(
        field::<16>(input, 0)? == [0; 16],
        0,
        "its first sixteen bytes are not noughts",
    )?;
    checked(
        field::<16>(input, 16)? == NON_VOLATILE_DATA.bytes(),
        16,
        "it is no volume of non-volatile data",
    )?;
    checked(
        u64_at(input, 32)? == input.len() as u64,
        32,
        "the length it gives is not its own",
    )?;
    checked(
        field::<4>(input, 40)? == *b"_FVH",
        40,
        "it has no firmware volume's signature",
    )?;
    let length = usize::from(u16_at(input, 48)?);
    checked(
        u16_at(input, 52)? == 0,
        52,
        "it has an extended header, which a variable store has not",
    )?;
    checked(field::<1>(input, 55)? == [2], 55, "its revision is not 2")?;
    let mut at = VOLUME_HEADER;
    let mut total: u64 = 0;
    loop {
        checked(
            at + 8 <= length,
            at,
            "its map of blocks runs past its header",
        )?;
        let (count, size) = (u32_at(input, at)?, u32_at(input, at + 4)?);
        at += 8;
        if (count, size) == (0, 0) {
            break;
        }
        total = total
            .checked_add(u64::from(count) * u64::from(size))
            .ok_or(Error::Malformed {
                at: at - 8,
                what: "its blocks add up to more than any volume holds",
            })?;
    }
    checked(
        at == length,
        48,
        "its header does not end where its map of blocks does",
    )?;
    checked(
        total == input.len() as u64,
        VOLUME_HEADER,
        "its blocks do not add up to its length",
    )?;
    let sum = input[..length]
        .as_chunks::<2>()
        .0
        .iter()
        .fold(0_u16, |sum, word| {
            sum.wrapping_add(u16::from_le_bytes(*word))
        });
    checked(sum == 0, 50, "its header's checksum does not hold")?;
    Ok(length)
}

/// The variables of the store between `start` and `end`, checked: erased
/// flash after the last of them.
fn variables(input: &[u8], start: usize, end: usize) -> Result<Vec<Variable>, Error> {
    let mut found = Vec::new();
    let mut at = start;
    while input.get(at..(at + 2).min(end)) == Some(START.as_slice()) {
        let (variable, next) = variable(input, at, end)?;
        found.push(variable);
        at = next;
    }
    checked(
        input[at..end].iter().all(|byte| *byte == ERASED),
        at,
        "it has bytes after its last variable that are not erased flash",
    )?;
    Ok(found)
}

/// The variable at `at`, and where the next would start.
fn variable(input: &[u8], at: usize, end: usize) -> Result<(Variable, usize), Error> {
    checked(
        at + VARIABLE_HEADER <= end,
        at,
        "a variable's header runs past the store",
    )?;
    let state = State::of(input[at + 2]).ok_or(Error::Malformed {
        at: at + 2,
        what: "a variable's state is none edk2 writes",
    })?;
    checked(
        input[at + 3] == 0,
        at + 3,
        "a variable's reserved byte is not nought",
    )?;
    let name_size = usize::try_from(u32_at(input, at + 36)?).unwrap_or(usize::MAX);
    let data_size = usize::try_from(u32_at(input, at + 40)?).unwrap_or(usize::MAX);
    let name_at = at + VARIABLE_HEADER;
    let data_at = name_at.saturating_add(name_size);
    let finished = data_at.saturating_add(data_size);
    checked(finished <= end, at + 36, "a variable runs past the store")?;
    let name = name(&input[name_at..data_at]).ok_or(Error::Malformed {
        at: name_at,
        what: "a variable's name is not UTF-16 ending in its one nought",
    })?;
    let next = aligned(finished);
    checked(
        next <= end,
        finished,
        "a variable's padding runs past the store",
    )?;
    checked(
        input[finished..next].iter().all(|byte| *byte == ERASED),
        finished,
        "a variable's padding is not erased flash",
    )?;
    let variable = Variable {
        name,
        vendor: Guid(field(input, at + 44)?),
        attributes: u32_at(input, at + 4)?,
        state,
        count: u64_at(input, at + 8)?,
        timestamp: field(input, at + 16)?,
        key_index: u32_at(input, at + 32)?,
        data: input[data_at..finished].to_vec(),
    };
    Ok((variable, next))
}

/// A variable's name: UTF-16, little-endian, with one nought, at its end.
fn name(bytes: &[u8]) -> Option<String> {
    let units: Vec<u16> = bytes
        .chunks(2)
        .map(|unit| Some(u16::from_le_bytes([unit[0], *unit.get(1)?])))
        .collect::<Option<_>>()?;
    let (last, name) = units.split_last()?;
    if *last != 0 || name.contains(&0) {
        return None;
    }
    String::from_utf16(name).ok()
}
