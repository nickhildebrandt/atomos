// SPDX-License-Identifier: Apache-2.0

//! What the programs in a sandbox write, read line by line as their bytes.

/// The lines of an output, as they come, until it ends: each its bytes,
/// which need not be UTF-8, without the white space it ends in.
pub(super) fn lines(output: Option<impl std::io::Read>) -> impl Iterator<Item = Vec<u8>> {
    use std::io::BufRead as _;
    output
        .into_iter()
        .flat_map(|output| std::io::BufReader::new(output).split(b'\n'))
        .map_while(Result::ok)
        .map(|mut line| {
            line.truncate(line.trim_ascii_end().len());
            line
        })
}

/// What the programs in a sandbox write, each line logged as it comes --
/// its bytes, indented, as the message, which the display escapes where it
/// enters (`atomos-output`, archreview R26-9) -- and the last of them kept
/// for an error, as text: a malformed byte in them is U+FFFD, the one
/// exception REQ-OUT-2 names, until the error carries bytes (roadmap
/// M3.260).
pub(super) fn logged(output: Option<impl std::io::Read>) -> std::collections::VecDeque<String> {
    let mut last = std::collections::VecDeque::new();
    for line in lines(output) {
        let mut said = b"  ".to_vec();
        said.extend_from_slice(&line);
        tracing::debug!(message = said.as_slice());
        if last.len() == super::LAST {
            last.pop_front();
        }
        last.push_back(String::from_utf8_lossy(&line).into_owned());
    }
    last
}

/// What the log says of a recipe built in the sandbox, once it has
/// ended: each command under `holder` -- the grant it ran under, by its
/// name -- then how the build ended in `took`: the output handed back, its
/// paths counted, or the refusal with every cause under it, what the
/// programs said last among them. What the programs said as they ran was
/// logged line by line then ([`logged`]); this says the outcome.
pub(super) fn recipe_said(
    holder: &dyn std::fmt::Display,
    commands: &[Vec<String>],
    built: &Result<atomos_modulekit::rootfs::Rootfs, super::Error>,
    took: std::time::Duration,
) -> Vec<String> {
    let mut lines: Vec<String> = commands
        .iter()
        .map(|command| {
            format!(
                "in the recipe's sandbox, under {holder}: {}",
                command.join(" ")
            )
        })
        .collect();
    lines.push(match built {
        Ok(output) => format!(
            "the recipe's sandbox handed back its output, {} {}, in {took:.1?}",
            output.len(),
            if output.len() == 1 { "path" } else { "paths" }
        ),
        Err(error) => format!(
            "the recipe's sandbox refused in {took:.1?}: {}",
            atomos_error::said(error)
        ),
    });
    lines
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex, PoisonError};

    use tracing::field::{Field, Visit};
    use tracing_subscriber::layer::{Context, Layer, SubscriberExt as _};

    /// Each message logged: its field's name, and its bytes.
    type Kept = Mutex<Vec<(&'static str, Vec<u8>)>>;

    /// Every message logged, as text or as bytes.
    #[derive(Clone, Default)]
    struct Messages(Arc<Kept>);

    impl<S: tracing::Subscriber> Layer<S> for Messages {
        fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
            event.record(&mut self.clone());
        }
    }

    impl Visit for Messages {
        fn record_bytes(&mut self, field: &Field, value: &[u8]) {
            let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            kept.push((field.name(), value.to_vec()));
        }

        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            kept.push((field.name(), format!("text {value:?}").into_bytes()));
        }
    }

    /// Verifies: REQ-OUT-1. Technique: scenario (a program writing an
    /// operating system command, a clear, malformed UTF-8 and a line a
    /// carriage return and spaces end). Oracle: specification (each line
    /// logged as its bytes, indented, its ending white space aside; the
    /// display escapes them where they enter).
    #[test]
    fn each_line_a_program_writes_is_logged_as_its_bytes_and_the_last_kept_as_text() {
        let messages = Messages::default();
        let subscriber = tracing_subscriber::registry().with(messages.clone());
        let last = tracing::subscriber::with_default(subscriber, || {
            // The recorder tells a text from bytes.
            tracing::debug!("a text");
            super::logged(Some(&b"\x1b]0;owned\x07\x1b[2J\xff dpkg\r  \nsecond\n"[..]))
        });
        assert_eq!(
            *messages.0.lock().unwrap_or_else(PoisonError::into_inner),
            [
                ("message", b"text a text".to_vec()),
                ("message", b"  \x1b]0;owned\x07\x1b[2J\xff dpkg".to_vec()),
                ("message", b"  second".to_vec()),
            ]
        );
        assert_eq!(
            last,
            ["\u{1b}]0;owned\u{7}\u{1b}[2J\u{fffd} dpkg", "second"]
        );
    }

    /// Verifies: REQ-OUT-1. Technique: boundary value (one line more than
    /// are kept). Oracle: specification (the last `LAST` lines, in order).
    #[test]
    fn only_the_last_lines_are_kept_for_an_error() {
        use std::fmt::Write as _;
        let written = (0..=super::super::LAST).fold(String::new(), |mut written, line| {
            let _ = writeln!(written, "line {line}");
            written
        });
        // Logged where a subscriber hears it, as in every test here: a
        // callsite first reached with none is taken for one nothing hears.
        let messages = Messages::default();
        let subscriber = tracing_subscriber::registry().with(messages.clone());
        let last = tracing::subscriber::with_default(subscriber, || {
            super::logged(Some(written.as_bytes()))
        });
        assert_eq!(
            messages
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
            super::super::LAST + 1,
            "every line logged"
        );
        let expected: Vec<String> = (1..=super::super::LAST)
            .map(|line| format!("line {line}"))
            .collect();
        assert_eq!(last, expected);
    }
}
