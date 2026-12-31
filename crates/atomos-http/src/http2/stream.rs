// SPDX-License-Identifier: Apache-2.0

//! Follows `h2`: `src/proto/streams/state.rs`,
//! `src/proto/streams/flow_control.rs`, `src/proto/streams/stream.rs`; the
//! states reserved by `PUSH_PROMISE` left out, and the caller's hold on a
//! stream the peer opened -- counted until the caller lets it go, so that work
//! a reset cancels is never more than the streams allowed -- are atomos's own.
//!
//! What is h2's: a stream's two halves, each awaiting its head, streaming or
//! closed; a window that may go below zero when a setting shrinks it; a
//! receiving window updated only once half of it is unclaimed; a
//! `content-length` counted down against the content that comes; and one empty
//! DATA frame allowed after a non-empty one.
//!
//! A stream's state (RFC 9113 section 5.1) and its flow-control windows
//! (section 5.2, section 6.9), as the connection keeps them.

use super::frame::WINDOW_MOST;

/// One direction of a stream: what its sender has sent of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Half {
    /// No head yet; a client's receiving half also between interim
    /// responses and the final one.
    Awaiting,
    /// The head sent, content or trailers may follow.
    Streaming,
    /// Ended: by `END_STREAM`, or by a reset.
    Closed,
}

/// A flow-control window as its sender counts it (RFC 9113 section
/// 6.9.1): it may go below zero when `SETTINGS_INITIAL_WINDOW_SIZE`
/// shrinks it (section 6.9.2), never above 2^31-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Window(i64);

impl Window {
    /// A window of `size`.
    pub(crate) fn new(size: u32) -> Self {
        Self(i64::from(size))
    }

    /// How many bytes it lets be sent: none where it is below zero.
    pub(crate) fn available(self) -> u32 {
        u32::try_from(self.0.max(0)).unwrap_or(WINDOW_MOST)
    }

    /// The window grown by `increment`.
    ///
    /// # Errors
    ///
    /// Where it would pass 2^31-1: a flow-control error (RFC 9113 section
    /// 6.9.1).
    pub(crate) fn grow(&mut self, increment: u32) -> Result<(), ()> {
        let grown = self.0 + i64::from(increment);
        if grown > i64::from(WINDOW_MOST) {
            return Err(());
        }
        self.0 = grown;
        Ok(())
    }

    /// The window shrunk by `amount`, below zero where it must.
    pub(crate) fn shrink(&mut self, amount: u32) {
        self.0 -= i64::from(amount);
    }

    /// The window moved by the difference of two initial sizes (RFC 9113
    /// section 6.9.2).
    ///
    /// # Errors
    ///
    /// Where it would pass 2^31-1.
    pub(crate) fn rebase(&mut self, old: u32, new: u32) -> Result<(), ()> {
        let moved = self.0 + i64::from(new) - i64::from(old);
        if moved > i64::from(WINDOW_MOST) {
            return Err(());
        }
        self.0 = moved;
        Ok(())
    }
}

/// A receiving window: what the peer may send, and what of it the caller
/// has consumed and so may be granted again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Receiving {
    /// What the peer may still send, as it counts.
    pub(crate) window: Window,
    /// The window the caller wants kept open.
    pub(crate) target: u32,
    /// Bytes received and not yet consumed by the caller.
    pub(crate) unconsumed: u32,
}

impl Receiving {
    /// A window of `size`, the target too.
    pub(crate) fn new(size: u32) -> Self {
        Self {
            window: Window::new(size),
            target: size,
            unconsumed: 0,
        }
    }

    /// `amount` bytes received.
    ///
    /// # Errors
    ///
    /// Where they are more than the window allowed: a flow-control error.
    pub(crate) fn receive(&mut self, amount: u32) -> Result<(), ()> {
        if amount > self.window.available() {
            return Err(());
        }
        self.window.shrink(amount);
        self.unconsumed = self.unconsumed.saturating_add(amount);
        Ok(())
    }

    /// `amount` bytes consumed by the caller: at most what is unconsumed.
    pub(crate) fn consume(&mut self, amount: u32) {
        self.unconsumed -= amount.min(self.unconsumed);
    }

    /// The increment a `WINDOW_UPDATE` grants now, where what the caller
    /// consumed and the peer was not granted again is half the target or
    /// more (h2's `unclaimed_capacity`, its ratio of one half): updates for
    /// small changes are not sent, each costing a frame.
    pub(crate) fn update(&self) -> Option<u32> {
        let open = i64::from(self.target) - i64::from(self.unconsumed);
        let unclaimed = open - self.window.0;
        (unclaimed > 0 && unclaimed >= i64::from(self.target) / 2)
            .then(|| u32::try_from(unclaimed).unwrap_or(WINDOW_MOST))
    }

    /// The update granted: the window grows by it.
    pub(crate) fn granted(&mut self, increment: u32) {
        // An update is at most what the target leaves open, so within
        // 2^31-1.
        let _ = self.window.grow(increment);
    }
}

/// How a stream's content is held to its `content-length`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Length {
    /// No length said.
    Unsaid,
    /// This many bytes still to come.
    Remaining(u64),
    /// A response to `HEAD`: no content, whatever its length says.
    Head,
}

impl Length {
    /// `amount` bytes came.
    ///
    /// # Errors
    ///
    /// More than the length said, or any content on a response to `HEAD`.
    pub(crate) fn take(&mut self, amount: u64) -> Result<(), ()> {
        match self {
            Self::Unsaid => Ok(()),
            Self::Head if amount == 0 => Ok(()),
            Self::Head => Err(()),
            Self::Remaining(left) => {
                *left = left.checked_sub(amount).ok_or(())?;
                Ok(())
            }
        }
    }

    /// Whether the content may end here.
    pub(crate) fn complete(self) -> bool {
        !matches!(self, Self::Remaining(left) if left > 0)
    }
}

/// A stream the connection keeps.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is a fact of the stream's own, set and read apart"
)]
#[derive(Debug, Clone)]
pub(crate) struct Stream {
    /// What this endpoint sends.
    pub(crate) sending: Half,
    /// What the peer sends.
    pub(crate) receiving: Half,
    /// What this endpoint may still send.
    pub(crate) send_window: Window,
    /// What the peer may still send.
    pub(crate) receive_window: Receiving,
    /// The content this endpoint still owes its `content-length`.
    pub(crate) send_length: Length,
    /// The content the peer still owes its `content-length`.
    pub(crate) receive_length: Length,
    /// How many interim responses came (a client's streams).
    pub(crate) interim: usize,
    /// Whether the caller holds work for it: a stream the peer opened,
    /// from the head delivered until the caller ends its side or lets it
    /// go. It is counted against the streams allowed while held.
    pub(crate) held: bool,
    /// Whether it waits in the list of window updates to send.
    pub(crate) updating: bool,
    /// Whether one empty DATA frame is forgiven: after a non-empty one, as
    /// h2 0.4.21 forgives one.
    pub(crate) empty_forgiven: bool,
    /// What its small DATA frames cost the connection's budget while the
    /// caller has not consumed their content (h2's `is_budgeted` frames).
    pub(crate) budgeted: usize,
    /// Where the peer's request on it was malformed and handed to the
    /// caller for one final response: the spans begun since, against the
    /// bound on how long it waits; its content is passed over.
    pub(crate) malformed: Option<u8>,
    /// Whether its close was added to the span's allowance of frames that
    /// carry nothing.
    pub(crate) counted: bool,
}

impl Stream {
    /// A stream with the windows the settings give.
    pub(crate) fn new(send_window: u32, receive_window: u32) -> Self {
        Self {
            sending: Half::Awaiting,
            receiving: Half::Awaiting,
            send_window: Window::new(send_window),
            receive_window: Receiving::new(receive_window),
            send_length: Length::Unsaid,
            receive_length: Length::Unsaid,
            interim: 0,
            held: false,
            updating: false,
            empty_forgiven: false,
            budgeted: 0,
            malformed: None,
            counted: false,
        }
    }

    /// Whether both halves have ended.
    pub(crate) fn closed(&self) -> bool {
        self.sending == Half::Closed && self.receiving == Half::Closed
    }

    /// Both halves ended at once: a reset.
    pub(crate) fn reset(&mut self) {
        self.sending = Half::Closed;
        self.receiving = Half::Closed;
    }
}

#[cfg(test)]
mod tests {
    use super::{Half, Length, Receiving, Stream, Window};
    use crate::http2::frame::WINDOW_MOST;

    #[test]
    fn a_window_goes_below_zero_by_a_setting_and_never_above_its_most() {
        // Ports h2 0.4.21: src/proto/streams/flow_control.rs (its Window's
        // arithmetic; sanity_unclaimed_ratio holds by construction here: the
        // ratio is one half, written once).
        let mut window = Window::new(10);
        window.shrink(15);
        assert_eq!(window.available(), 0);
        assert_eq!(window.grow(10), Ok(()));
        assert_eq!(window.available(), 5);
        assert_eq!(window.rebase(65_535, 0), Ok(()));
        assert_eq!(window.available(), 0);
        let mut most = Window::new(WINDOW_MOST);
        assert_eq!(most.grow(1), Err(()));
        assert_eq!(most.rebase(0, 1), Err(()));
        assert_eq!(most.available(), WINDOW_MOST);
    }

    #[test]
    fn a_receiving_window_is_updated_once_half_of_it_is_consumed() {
        // State transition: receive, consume, update, grant; boundary at
        // half the target.
        let mut window = Receiving::new(100);
        assert_eq!(window.receive(101), Err(()));
        assert_eq!(window.receive(49), Ok(()));
        window.consume(49);
        assert_eq!(window.update(), None, "49 of 100 is below half");
        assert_eq!(window.receive(1), Ok(()));
        assert_eq!(window.update(), None, "received but not consumed");
        window.consume(1000);
        assert_eq!(window.unconsumed, 0);
        assert_eq!(window.update(), Some(50));
        window.granted(50);
        assert_eq!(window.update(), None);
        assert_eq!(window.window.available(), 100);
    }

    #[test]
    fn a_length_is_counted_down_and_a_head_response_takes_none() {
        let mut length = Length::Remaining(3);
        assert!(!length.complete());
        assert_eq!(length.take(2), Ok(()));
        assert_eq!(length.take(2), Err(()));
        assert_eq!(length.take(1), Ok(()));
        assert!(length.complete());
        let mut head = Length::Head;
        assert_eq!(head.take(0), Ok(()));
        assert_eq!(head.take(1), Err(()));
        assert!(head.complete());
        let mut unsaid = Length::Unsaid;
        assert_eq!(unsaid.take(u64::MAX), Ok(()));
    }

    #[test]
    fn a_stream_is_closed_when_both_halves_are() {
        let mut stream = Stream::new(1, 1);
        assert!(!stream.closed());
        stream.sending = Half::Closed;
        assert!(!stream.closed());
        stream.reset();
        assert!(stream.closed());
    }
}
