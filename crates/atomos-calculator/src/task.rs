// SPDX-License-Identifier: GPL-3.0-or-later

//! What a task on another thread came to (the rulebook, R12.2): its value,
//! or its panic as an error the program says, never a panic of its own.

use std::any::Any;

atomos_error::error! {
    /// A task on another thread that panicked: its panic, as an error.
    #[error("a task panicked: {said}")]
    #[derive(Debug, Clone)]
    pub(crate) struct Panicked {
        /// What the panic said, where it said a text.
        pub(crate) said: String,
    }
}

impl From<Box<dyn Any + Send>> for Panicked {
    fn from(payload: Box<dyn Any + Send>) -> Self {
        let said = payload
            .downcast_ref::<&str>()
            .map(|said| (*said).to_owned())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        Self { said }
    }
}

/// What a task on another thread came to: its value, or its panic.
pub(crate) fn joined<T>(result: Result<T, Box<dyn std::any::Any + Send>>) -> Result<T, Panicked> {
    result.map_err(Panicked::from)
}

#[cfg(test)]
mod tests {
    use super::{Panicked, joined};

    #[test]
    fn a_panic_is_said_as_an_error() {
        let said = |payload: Box<dyn std::any::Any + Send>| Panicked::from(payload).said;
        assert_eq!(said(Box::new("a text")), "a text");
        assert_eq!(said(Box::new(String::from("a string"))), "a string");
        assert_eq!(said(Box::new(7_u8)), "");
        assert_eq!(joined(Ok::<u8, _>(1)).ok(), Some(1));
        let panicked: std::thread::Result<u8> = Err(Box::new("lost"));
        assert_eq!(
            joined(panicked).err().map(|error| error.said),
            Some("lost".to_owned())
        );
    }
}
