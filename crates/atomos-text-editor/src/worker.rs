// SPDX-License-Identifier: GPL-3.0-or-later

//! Work done on GIO's pool of threads, off the main thread: what it came
//! to, its panic an error like the work's own.

/// What a piece of work on GIO's pool came to, as `gio::spawn_blocking`
/// answers it: the work's own outcome, or, where the work panicked, an
/// error that says so.
///
/// # Errors
///
/// The work's own error, or one saying that the worker panicked.
pub fn joined<T>(
    answer: Result<Result<T, std::io::Error>, Box<dyn std::any::Any + Send>>,
) -> Result<T, std::io::Error> {
    answer.unwrap_or_else(|_| Err(std::io::Error::other("the worker panicked")))
}

#[cfg(test)]
mod tests {
    use super::joined;

    /// The work's outcome is handed on as it is; a panic is said as an
    /// error of its own.
    #[test]
    fn a_panic_of_the_work_is_said_as_an_error() {
        assert_eq!(joined(Ok(Ok(3))).ok(), Some(3));
        let refused = joined::<()>(Ok(Err(std::io::Error::from(
            std::io::ErrorKind::PermissionDenied,
        ))));
        assert_eq!(
            refused.err().map(|error| error.kind()),
            Some(std::io::ErrorKind::PermissionDenied)
        );
        let panicked = joined::<()>(Err(Box::new("lost")));
        assert_eq!(
            panicked.err().map(|error| atomos_error::said(&error)),
            Some("the worker panicked".to_owned())
        );
    }
}
