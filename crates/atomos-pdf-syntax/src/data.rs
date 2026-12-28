// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-syntax`: `hayro-syntax/src/data.rs`; changed by atomos as the
//! crate's `ATTRIBUTION.md` says file by file.
//!
//! A file's bytes, shared by every object read from them.

use std::fmt::{Debug, Formatter};
use std::sync::Arc;

/// The bytes of a file, held once and shared.
#[derive(Clone)]
pub struct Bytes {
    inner: Arc<dyn AsRef<[u8]> + Send + Sync>,
}

impl Debug for Bytes {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "Bytes({})", self.as_ref().len())
    }
}

impl AsRef<[u8]> for Bytes {
    fn as_ref(&self) -> &[u8] {
        (*self.inner).as_ref()
    }
}

impl<T: AsRef<[u8]> + Send + Sync + 'static> From<Arc<T>> for Bytes {
    fn from(data: Arc<T>) -> Self {
        Self { inner: data }
    }
}

impl From<Vec<u8>> for Bytes {
    fn from(data: Vec<u8>) -> Self {
        Self {
            inner: Arc::new(data),
        }
    }
}
