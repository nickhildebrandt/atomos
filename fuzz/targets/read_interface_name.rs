// SPDX-License-Identifier: Apache-2.0

//! A network interface's name as its one reader reads it (§7: every parser
//! boundary), `atomos_interface_name::InterfaceName::read` (roadmap
//! M3.388): a card's name in a configuration, in what the kernel answers,
//! in every call that names a card.
//!
//! What reads is a name the kernel's rule takes -- the rule the crate's
//! kernel test holds to the kernel itself, `tests/common/kernel.rs`, read
//! here as it is written there -- and its bytes, its text and its
//! field are the input's, read back from its text as itself. A refusal
//! names what the input is: a byte it holds at that offset, after bytes a
//! name may hold; its length past fifteen; the word; or a number, of a
//! name's bytes alone.
//!
//! Checksums: none.

use atomos_interface_name::{Error, FIELD, InterfaceName};

/// The kernel's rule, as the crate's kernel test holds it to the kernel:
/// one text of it, which this oracle and that test share.
#[path = "../../crates/atomos-interface-name/tests/common/kernel.rs"]
mod kernel;

/// Whether a name may hold `byte`: printable ASCII but `/`, `:` and `%`.
fn admitted(byte: u8) -> bool {
    (b'!'..=b'~').contains(&byte) && !b"/:%".contains(&byte)
}

/// One run: read the input as a name.
fn exercise(data: &[u8]) {
    match InterfaceName::read(data) {
        Ok(name) => {
            assert!(kernel::takes(data), "{}", data.escape_ascii());
            assert_eq!(name.as_bytes(), data);
            assert_eq!(name.to_string().as_bytes(), data);
            assert_eq!(name.as_str().parse::<InterfaceName>().as_ref(), Ok(&name));
            let field = name.field();
            assert_eq!(&field[..data.len()], data);
            assert!(field[data.len()..].iter().all(|&byte| byte == 0));
        }
        Err(Error::Empty) => assert!(data.is_empty()),
        Err(Error::Long { length }) => {
            assert_eq!(length, data.len());
            assert!(length >= FIELD);
        }
        Err(Error::Byte { byte, offset }) => {
            assert_eq!(data.get(offset), Some(&byte));
            assert!(!admitted(byte));
            assert!(data.iter().take(offset).all(|&before| admitted(before)));
        }
        Err(Error::Reserved { word }) => assert_eq!(word.as_bytes(), data),
        Err(Error::Number) => {
            assert!(data.iter().all(|&byte| admitted(byte)));
            assert!(data.iter().any(u8::is_ascii_digit));
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
