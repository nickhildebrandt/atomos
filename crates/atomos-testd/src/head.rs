// SPDX-License-Identifier: Apache-2.0

//! The head of an HTTP answer -- the status line and the headers -- as the
//! TLS checker reads it of the server it asks (Q-249): the server is the
//! one under test, and the reading ends in a head or in a refusal. Fuzzed
//! as `read_https_head` (§7).

/// What was read is no HTTP answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("no HTTP answer")]
pub struct NotHttp;

/// The head of an HTTP answer, each line ending in a newline alone, from
/// what was read of it.
///
/// # Errors
///
/// [`NotHttp`]: what was read is no HTTP answer.
pub fn read(answer: &[u8]) -> Result<String, NotHttp> {
    let text = String::from_utf8_lossy(answer);
    let head = text.split("\r\n\r\n").next().unwrap_or_default();
    if head.starts_with("HTTP/") {
        Ok(head.replace("\r\n", "\n"))
    } else {
        Err(NotHttp)
    }
}

#[cfg(test)]
mod tests {
    use super::{NotHttp, read};

    #[test]
    fn the_head_of_an_answer_is_read_and_what_is_no_http_refused() {
        assert_eq!(
            read(b"HTTP/1.1 204 No Content\r\nServer: x\r\n\r\nbody"),
            Ok("HTTP/1.1 204 No Content\nServer: x".to_owned())
        );
        assert_eq!(read(b"SSH-2.0-OpenSSH_9.9\r\n"), Err(NotHttp));
        assert_eq!(NotHttp.to_string(), "no HTTP answer");
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever a server answers -- it is the one under test -- the head
        /// is read or refused, and what is read is HTTP's.
        #[test]
        fn any_answer_is_read_or_refused(
            answer in proptest::collection::vec(proptest::num::u8::ANY, 0..200),
            http in proptest::bool::ANY,
        ) {
            let answer = if http { [b"HTTP/1.1 200 OK\r\n".as_slice(), &answer].concat() } else { answer };
            if let Ok(head) = read(&answer) {
                proptest::prop_assert!(head.starts_with("HTTP/"));
            }
        }
    }
}
