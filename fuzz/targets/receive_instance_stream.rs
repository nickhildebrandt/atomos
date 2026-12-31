// SPDX-License-Identifier: Apache-2.0

//! What the node's listener of the instance channel reads off a guest's
//! vsock connection (§7: every outermost reader is fuzzed raw, C-FUZZ-2;
//! decision 0374): `atomos_instance_listener::relay::request`, the first
//! function of atomos a guest's bytes reach, reading a stream whose every
//! byte is the input -- the header taken first and held to its kind's
//! bound before the body is read, then the body to the length the header
//! says, then the frame read whole -- as often as one connection carries
//! requests (`relay::REQUESTS`). `read_instance_frames` reads the frames
//! as bytes already cut; this one reads them as the listener takes them
//! off the stream. The guest is any virtual machine instance of the node,
//! and what it sends a guest's root may write.
//!
//! What is checked, and nothing more: nothing panics; a request read is
//! the very bytes the stream began with at that place, written again as
//! its one frame; the stream is read to its end only where every request
//! before was read whole; a stream that ends within a header or a body is
//! the connection's fault, and anything else refused is the request's.
//!
//! Its seeds are frames of the channel's own form, those of
//! `read_instance_frames`: an enrolment, a proof, the two on one
//! connection; the enrolment cut within the format's name, after it, after
//! the kind, within the length, after the header, within a field's length,
//! within a field and between the fields, and the proof cut within its name
//! after a whole enrolment; a body's length one past the enrolment's bound
//! and one past the proof's; and a refusal, an answer's kind, which travels
//! the other way.
//!
//! Checksums: none.

use std::io::ErrorKind;

use atomos_instance_listener::relay::{self, Fault, REQUESTS};

/// One run: the input as all a guest sends on one connection.
fn exercise(data: &[u8]) {
    let mut stream = data;
    let mut taken = 0;
    for _ in 0..REQUESTS {
        match relay::request(&mut stream) {
            Ok(Some(request)) => {
                let frame = request.encoded();
                assert_eq!(
                    data.get(taken..taken + frame.len()),
                    Some(frame.as_slice()),
                    "a request read is the bytes it came as"
                );
                taken += frame.len();
            }
            Ok(None) => {
                assert_eq!(taken, data.len(), "a stream ends only after a request");
                return;
            }
            Err(Fault::Instance(error)) => {
                assert_eq!(error.kind(), ErrorKind::UnexpectedEof, "{error}");
                return;
            }
            Err(fault) => {
                assert!(
                    matches!(fault, Fault::Request(_)),
                    "no issuer is asked while a request is read: {fault}"
                );
                return;
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
