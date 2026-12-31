// SPDX-License-Identifier: Apache-2.0

//! The fuzz workspace's way in (`read_spa_events`): the four callbacks a
//! device's listener is handed, called with structures built from any
//! bytes, as a plugin would build them -- every pointer one to memory that
//! is there, so that what is fuzzed is what the plugin says, never whether
//! its memory is. A POD whose header claims more than its bytes is laid in
//! memory of the size it claims, up to the bound and a word, zeroed past
//! the input.
//!
//! The input is read a byte at a time: the first is the last sequence
//! asked; then each record's first byte picks the callback, modulo four --
//! `info`, `result`, `event`, `object_info` -- and what follows is its
//! arguments, each a byte, a string a length byte and its bytes, a
//! dictionary a count byte and its strings, a POD a length of two bytes
//! and its bytes.

use std::cell::Cell;
use std::ffi::{c_char, c_void};
use std::rc::Rc;

use super::{
    Event, Listener, MOST_POD, ffi, on_event, on_info, on_object_info, on_result, resumed,
};

/// The input, read from its front.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    /// Its next byte, zero past its end.
    fn byte(&mut self) -> u8 {
        let (first, rest) = self
            .0
            .split_first()
            .map_or((0, &[][..]), |(first, rest)| (*first, rest));
        self.0 = rest;
        first
    }

    /// Its next `count` bytes, or as many as are left.
    fn bytes(&mut self, count: usize) -> Vec<u8> {
        let (taken, rest) = self.0.split_at(count.min(self.0.len()));
        self.0 = rest;
        taken.to_vec()
    }

    /// A string with its NUL, of a length byte's bytes, none a NUL; or
    /// none where the length byte is 255.
    fn string(&mut self) -> Option<Vec<u8>> {
        let length = self.byte();
        if length == u8::MAX {
            return None;
        }
        let mut bytes: Vec<u8> = self
            .bytes(usize::from(length))
            .into_iter()
            .map(|byte| byte.max(1))
            .collect();
        bytes.push(0);
        Some(bytes)
    }

    /// A POD's memory: a two-byte length's bytes, laid in words long
    /// enough for what its header claims, up to the bound.
    fn pod(&mut self) -> Vec<u64> {
        let length = usize::from(u16::from_le_bytes([self.byte(), self.byte()]));
        let bytes = self.bytes(length);
        let mut header = [0_u8; 4];
        for (to, from) in header.iter_mut().zip(&bytes) {
            *to = *from;
        }
        // A body past the bound is refused unread: memory for it is not
        // laid.
        let claimed = u32::from_ne_bytes(header).min(MOST_POD) as usize;
        let words = (8 + claimed).max(bytes.len()).div_ceil(8);
        let mut memory = vec![0_u64; words];
        for (word, chunk) in memory.iter_mut().zip(bytes.chunks(8)) {
            let mut eight = [0_u8; 8];
            eight[..chunk.len()].copy_from_slice(chunk);
            *word = u64::from_ne_bytes(eight);
        }
        memory
    }
}

/// A key and its value, each with its NUL, or none.
type Pair = (Option<Vec<u8>>, Option<Vec<u8>>);

/// A dictionary's strings and items, alive while the dictionary is used.
struct Dictionary {
    /// Each key and value with its NUL.
    strings: Vec<Pair>,
    /// The items pointing at them.
    items: Vec<ffi::spa_dict_item>,
}

impl Dictionary {
    /// A count byte's items, each a key and a value.
    fn read(input: &mut Input<'_>) -> Self {
        let count = input.byte();
        let strings: Vec<_> = (0..count)
            .map(|_| (input.string(), input.string()))
            .collect();
        let pointer = |string: &Option<Vec<u8>>| {
            string
                .as_ref()
                .map_or(std::ptr::null(), |string| string.as_ptr().cast::<c_char>())
        };
        let items = strings
            .iter()
            .map(|(key, value)| ffi::spa_dict_item {
                key: pointer(key),
                value: pointer(value),
            })
            .collect();
        Self { strings, items }
    }

    /// The dictionary.
    fn dictionary(&self) -> ffi::spa_dict {
        ffi::spa_dict {
            flags: 0,
            n_items: u32::try_from(self.strings.len()).unwrap_or(0),
            items: self.items.as_ptr(),
        }
    }
}

/// The events a listener makes of what `input` describes; a panic of a
/// reader resumed, as a device resumes it, so that the fuzzer and its
/// replay see it.
pub(crate) fn heard(input: &[u8]) -> Vec<Event> {
    let mut input = Input(input);
    let asked = i32::from(input.byte());
    let listener = Listener::new(Rc::new(Cell::new(None)), asked);
    let data = (&raw const listener).cast_mut().cast::<c_void>();
    while !input.0.is_empty() {
        match input.byte() % 4 {
            0 => {
                let mask = u64::from(input.byte());
                let dictionary = Dictionary::read(&mut input);
                let props = dictionary.dictionary();
                let count = input.byte();
                let mut params: Vec<ffi::spa_param_info> = (0..count)
                    .map(|_| ffi::spa_param_info {
                        id: u32::from(input.byte()),
                        flags: u32::from(input.byte()),
                        user: 0,
                        seq: 0,
                        padding: [0; 4],
                    })
                    .collect();
                let info = ffi::spa_device_info {
                    version: 0,
                    change_mask: mask,
                    flags: u64::from(input.byte()),
                    props: &raw const props,
                    params: params.as_mut_ptr(),
                    n_params: u32::from(count),
                };
                // SAFETY: SP-7 and SP-8 -- the listener, and information
                // whose dictionary and parameters are alive for the call,
                // as many as it counts.
                unsafe { on_info(data, &raw const info) };
            }
            1 => {
                let seq = i32::from(input.byte().cast_signed());
                let res = i32::from(input.byte().cast_signed());
                let kind = u32::from(input.byte() % 3);
                let memory = input.pod();
                let mut params = ffi::spa_result_device_params {
                    id: u32::from(input.byte()),
                    index: u32::from(input.byte()),
                    next: u32::from(input.byte()),
                    param: memory.as_ptr().cast_mut().cast::<ffi::spa_pod>(),
                };
                let result = (&raw mut params).cast::<c_void>();
                // SAFETY: SP-7 and SP-8 -- the listener, and a parameter
                // whose POD lies in memory as long as its header claims, up
                // to the bound and a word, whatever kind it is said to be.
                unsafe { on_result(data, seq, res, kind, result) };
            }
            2 => {
                let memory = input.pod();
                let event = memory.as_ptr().cast::<ffi::spa_event>();
                // SAFETY: SP-7 and SP-8 -- the listener, and a POD that lies
                // in memory as long as its header claims, up to the bound
                // and a word (`Input::pod`).
                unsafe { on_event(data, event) };
            }
            _ => {
                let id = u32::from(input.byte());
                if id == u32::from(u8::MAX) {
                    // SAFETY: SP-7 -- the listener; an object gone.
                    unsafe { on_object_info(data, id, std::ptr::null()) };
                    continue;
                }
                let kind = input.string();
                let factory = input.string();
                let mask = u64::from(input.byte());
                let dictionary = Dictionary::read(&mut input);
                let props = dictionary.dictionary();
                let pointer = |string: &Option<Vec<u8>>| {
                    string
                        .as_ref()
                        .map_or(std::ptr::null(), |string| string.as_ptr().cast::<c_char>())
                };
                let info = ffi::spa_device_object_info {
                    version: 0,
                    type_: pointer(&kind),
                    factory_name: pointer(&factory),
                    change_mask: mask,
                    flags: u64::from(input.byte()),
                    props: &raw const props,
                };
                // SAFETY: SP-7 and SP-8 -- the listener, and information
                // whose strings and dictionary are alive for the call.
                unsafe { on_object_info(data, id, &raw const info) };
            }
        }
    }
    resumed(&listener.caught);
    listener.events.take()
}
