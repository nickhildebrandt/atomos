// SPDX-License-Identifier: Apache-2.0

//! What the atomos Desktop's compositor and the programs that read it
//! share: its frame records ([`frame_record`]), which the compositor
//! will write on its debug Varlink interface (roadmap M22.6) and the fluidity
//! harness reads and holds to the kernel's trace (decision 0225); and its
//! observation ([`observation`]), what a session shows as the compositor
//! sees it, which it tells the test agent alone and the session driver
//! reads (the session road, D-20261227-1526-4) -- one definition each, so
//! that neither side links the other and the two cannot write a record or
//! an event two ways (CONTRIBUTING §5d rule 4).
//!
//! A pure leaf: types, a reader and a writer, no input or output, Apache
//! licensed, so that the GPL compositor and the harness, never shipped,
//! both reach it (§11) and the CI's driver, which links the harness, still
//! builds while the product does not (decision 0059).
//!
//! ```
//! use atomos_compositor_interface::frame_record::read;
//!
//! // A frame dispatched and never shown: every field written, `null` where
//! // it has no value.
//! let line = r#"{"output":0,"frame":1,"target_sequence":null,"target_us":null,"deadline_us":null,"dispatch_us":5,"lateness_us":0,"cpu_us":2,"gpu_us":null,"submit_us":null,"drawn_us":null,"presented":null,"missed":null,"planes":null,"rejected":null,"profile":null,"pointer_alone_us":null}"#;
//! let records = read(line).expect("one record");
//! assert_eq!(records[0].json(), line);
//! ```

#![forbid(unsafe_code)]

pub mod frame_record;
pub mod observation;
