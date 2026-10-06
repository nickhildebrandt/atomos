// SPDX-License-Identifier: Apache-2.0

//! One file, served over HTTP to a machine that boots from the network.
//!
//! A `network_boot` image is fetched by the firmware every time the machine
//! starts. The harness serves it the way the network it boots from would --
//! over HTTP, from the host, which a guest on QEMU's own network reaches at
//! `10.0.2.2` -- so that an acceptance test boots it the way it is meant to be
//! booted rather than from a disk it never has.
//!
//! Not a web server: one path, `HEAD` and `GET`, one request per connection,
//! and anything else answered 404. It stops when it is dropped.

use std::fs::File;
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

/// Where a guest on QEMU's user network finds the host.
const THE_HOST: &str = "10.0.2.2";

/// A file being served, until this is dropped.
#[derive(Debug)]
pub struct Served {
    url: String,
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    fetched: Arc<AtomicUsize>,
    thread: Option<JoinHandle<()>>,
}

impl Served {
    /// Serve `file` under its own name.
    ///
    /// # Panics
    ///
    /// If no port on the loopback can be had, or the file has no name.
    #[must_use]
    pub fn start(file: &Path) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
        let address = listener.local_addr().expect("the port it was given");
        let name = file
            .file_name()
            .expect("a file served has a name")
            .to_string_lossy()
            .into_owned();
        let path = format!("/{name}");
        let file = file.to_owned();
        let stop = Arc::new(AtomicBool::new(false));
        let fetched = Arc::new(AtomicUsize::new(0));
        let thread = std::thread::spawn({
            let stop = Arc::clone(&stop);
            let fetched = Arc::clone(&fetched);
            move || {
                for connection in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    // A connection that went wrong is the guest's to retry,
                    // and what it made of that is in what it says.
                    if let Ok(connection) = connection
                        && answer(connection, &path, &file).unwrap_or(false)
                    {
                        fetched.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        });
        Self {
            url: format!("http://{THE_HOST}:{}/{name}", address.port()),
            address,
            stop,
            fetched,
            thread: Some(thread),
        }
    }

    /// Where a guest on QEMU's user network fetches it from.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// How many times it was fetched whole: a `GET` answered to the end.
    #[must_use]
    pub fn fetched(&self) -> usize {
        self.fetched.load(Ordering::SeqCst)
    }

    /// Where it is served on the host, for a test of the server itself.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // The listener is waiting for a connection; this is the one it gets.
        let _ = TcpStream::connect(self.address);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Answer one request. True for a `GET` of the file, answered to the end.
fn answer(mut connection: TcpStream, path: &str, file: &Path) -> std::io::Result<bool> {
    connection.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = BufReader::new(connection.try_clone()?);
    let mut request = String::new();
    reader.read_line(&mut request)?;
    // The headers say nothing this server needs.
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 || header.trim().is_empty() {
            break;
        }
    }

    let mut words = request.split_whitespace();
    match (words.next(), words.next()) {
        (Some(method @ ("GET" | "HEAD")), Some(target)) if target == path => {
            let length = std::fs::metadata(file)?.len();
            // `application/efi` is what the UEFI specification calls an image
            // the firmware should start, rather than a disk it should mount.
            write!(
                connection,
                "HTTP/1.1 200 OK\r\nContent-Type: application/efi\r\nContent-Length: {length}\r\n\
                 Connection: close\r\n\r\n"
            )?;
            if method == "HEAD" {
                return Ok(false);
            }
            std::io::copy(&mut File::open(file)?, &mut connection)?;
            Ok(true)
        }
        _ => {
            write!(
                connection,
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )?;
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Served;
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;

    fn asked(served: &Served, request: &str) -> Vec<u8> {
        let mut connection = TcpStream::connect(served.address()).expect("the server is there");
        connection
            .write_all(request.as_bytes())
            .expect("the request goes out");
        let mut answer = Vec::new();
        connection
            .read_to_end(&mut answer)
            .expect("the answer comes back");
        answer
    }

    #[test]
    fn the_file_is_served_whole_under_its_name_and_nothing_else_is() {
        let directory = std::env::temp_dir().join(format!("served-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("a directory");
        let file = directory.join("image.efi");
        let bytes: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&file, &bytes).expect("the file");

        let served = Served::start(&file);
        assert!(
            served.url().starts_with("http://10.0.2.2:"),
            "{}",
            served.url()
        );
        assert!(served.url().ends_with("/image.efi"), "{}", served.url());

        let head = asked(&served, "HEAD /image.efi HTTP/1.1\r\nHost: x\r\n\r\n");
        let head = String::from_utf8(head).expect("headers are text");
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        assert!(head.contains("Content-Length: 300000\r\n"), "{head}");
        assert!(head.ends_with("\r\n\r\n"), "a HEAD has no body: {head:?}");

        let get = asked(&served, "GET /image.efi HTTP/1.1\r\nHost: x\r\n\r\n");
        let body = get
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|end| &get[end + 4..])
            .expect("headers, then the body");
        assert_eq!(body, &bytes[..]);

        let missing = asked(&served, "GET /other.efi HTTP/1.1\r\n\r\n");
        assert!(missing.starts_with(b"HTTP/1.1 404"), "only the one file");
        let other = asked(&served, "PUT /image.efi HTTP/1.1\r\n\r\n");
        assert!(other.starts_with(b"HTTP/1.1 404"), "only reading it");

        assert_eq!(served.fetched(), 1, "one GET of the file, answered whole");
        drop(served);
        std::fs::remove_dir_all(&directory).expect("cleaned up");
    }
}
