// SPDX-License-Identifier: MIT OR Apache-2.0

//! Minimal Sans-IO HTTP request/response types and RFC 3986 percent encoding.

use std::fmt::Write as _;

/// Outbound HTTP request descriptor produced by Sans-IO API clients.
#[derive(Debug, Clone)]
pub struct HttpRequest<'a> {
    /// HTTP method (`GET`, `POST`, etc.).
    pub method: &'a str,
    /// Absolute HTTPS target URL.
    pub url: &'a str,
    /// Request header `(name, value)` pairs.
    pub headers: &'a [(&'a str, &'a str)],
    /// Optional request body bytes.
    pub body: Option<&'a [u8]>,
    /// Caller-enforced timeout in seconds.
    pub timeout_secs: u64,
    /// Caller-enforced response body limit in bytes.
    pub max_response_bytes: usize,
}

impl<'a> HttpRequest<'a> {
    /// Construct a bounded `GET` request with default timeout (15s) and size limit (1 MiB).
    pub fn get(url: &'a str) -> Self {
        Self {
            method: "GET",
            url,
            headers: &[],
            body: None,
            timeout_secs: 15,
            max_response_bytes: 1024 * 1024,
        }
    }
}

/// HTTP response bytes returned by a [`SyncHttpTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code (e.g. `200`, `404`).
    pub status: u16,
    /// Raw response body bytes.
    pub body: Vec<u8>,
}

/// Synchronous HTTP transport injected by native callers or mock test doubles.
pub trait SyncHttpTransport {
    /// Execute `req` and return the raw response.
    fn send(&self, req: &HttpRequest<'_>) -> Result<HttpResponse, String>;
}

/// Percent-encode a single URL query/path component per RFC 3986 unreserved characters.
pub fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}
