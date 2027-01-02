// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The holder of S3's secret access keys, a process apart from the one
//! that reads requests (CONTRIBUTING §11d, "What a server reads before it
//! knows who speaks"): the process that parses what arrives before it
//! knows who speaks holds no key, and asks the holder whether a signature
//! a client claims is the one its key makes; the holder, which reads
//! nothing of the network, answers a verdict, never a key or a signature.
//! The two talk over a socket pair (§11d, "Service to service over a
//! socket"), one record of `atomos_s3::signature::seam` and its answer at a
//! time.
//!
//! - [`Remote`]: the reader's [`Signer`](atomos_s3::signature::Signer),
//!   over its end of the pair -- the reader cannot tell it from the one
//!   signer that holds keys, `AccessKeys`, in its own process: it asks
//!   each claim as a record and reads the verdict answered, waiting
//!   [`PATIENCE`] at most, and asks nothing more once one went
//!   unanswered.
//! - [`hold`]: the holder's side, on the one event loop (decision 0149):
//!   each claim the reader's end brings judged by the holder's signer and
//!   answered, a record that is no claim refused saying why, until the
//!   reader closes its end.
//!
//! The pair speaks atomos-signer's form of a socket pair: a
//! `SOCK_SEQPACKET` record each way, the reader's side its `Records` --
//! the records beneath its typed `Session`, never the session itself --,
//! each answer read within its bound and nothing asked again once one went
//! unanswered, and the holder's read of a record its `record_of`. The
//! gateway's program, its two units and their confinement are roadmap row
//! M23.7's, which composes them of this crate (47-s3gateway).
//!
//! # Example
//!
//! The holder on a loop of its own, here a thread's, holding AWS's example
//! key; the reader asking it across the pair, as it asks any signer:
//!
//! ```
//! use atomos_event_loop::EventLoop;
//! use atomos_s3::signature::{
//!     AccessKeys, AmzDate, Claim, Credential, Signature, Signed, Signer, Verdict,
//! };
//! use atomos_secret::SecretString;
//! use atomos_syscall::net::{AddressFamily, SocketType, socketpair};
//!
//! type Failed = Box<dyn std::error::Error + Send + Sync>;
//!
//! let (reader, holder) = socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None)
//!     .map_err(std::io::Error::from)?;
//! let holding = std::thread::spawn(move || -> Result<(), Failed> {
//!     let keys = AccessKeys::new([(
//!         "AKIDEXAMPLE".to_owned(),
//!         SecretString::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into()),
//!     )])?;
//!     let mut event_loop = EventLoop::<()>::new()?;
//!     atomos_s3_keys::hold(&event_loop.handle(), holder, keys, event_loop.stop())?;
//!     event_loop.run(&mut (), |()| None)?;
//!     Ok(())
//! });
//!
//! let remote = atomos_s3_keys::Remote::new(reader);
//! let claim = Claim {
//!     credential: Credential::read("AKIDEXAMPLE/20130524/us-east-1/s3/aws4_request")?,
//!     date: AmzDate::read(b"20130524T000000Z")?,
//!     over: Signed::request("GET\n/test.txt\n\nhost:examplebucket.s3.amazonaws.com\n"),
//!     signature: Signature::read(&[b'0'; 64])?,
//! };
//! assert_eq!(remote.matches(&claim)?, Verdict::Differs);
//! drop(remote);
//! holding.join().map_err(|_| "the holder's thread panicked")??;
//! # Ok::<(), Failed>(())
//! ```

#![forbid(unsafe_code)]

mod holder;
mod remote;

pub use self::holder::{Error, answered, hold};
pub use self::remote::{PATIENCE, Remote};
