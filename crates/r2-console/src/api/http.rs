// The HTTP/1.1 subset of the local API (spec §5.21): one request per connection, a JSON
// body announced by Content-Length, `Connection: close` on every answer. Written over
// `Read`/`Write` so it is tested without a socket.
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// Request line + headers.
pub(crate) const MAX_HEAD: usize = 16 * 1024;
/// The JSON body.
pub(crate) const MAX_BODY: usize = 1024 * 1024;
/// A request must be complete within this time of its connection being served.
pub(crate) const REQUEST_DEADLINE: Duration = Duration::from_secs(5);

#[derive(Debug, Default)]
pub(crate) struct Request {
    pub(crate) method: String,
    /// The path without the query, as sent.
    pub(crate) path: String,
    /// Decoded query pairs, in order.
    pub(crate) query: Vec<(String, String)>,
    /// (lower-case name, trimmed value), in order.
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl Request {
    /// The first header of that (lower-case) name.
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
    /// The last query value of that name.
    pub(crate) fn query(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug)]
pub(crate) struct Response {
    pub(crate) status: u16,
    pub(crate) body: Value,
}

impl Response {
    pub(crate) fn ok(body: Value) -> Self {
        Self { status: 200, body }
    }
    /// `{"error": {"kind", "message", "hint"}}`.
    pub(crate) fn error(status: u16, kind: &str, message: &str, hint: Option<&str>) -> Self {
        Self {
            status,
            body: json!({"error": {"kind": kind, "message": message, "hint": hint}}),
        }
    }
    /// The error message of an error answer.
    pub(crate) fn error_message(&self) -> Option<&str> {
        self.body.get("error")?.get("message")?.as_str()
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        _ => "Internal Server Error",
    }
}

fn bad(message: &str) -> Response {
    Response::error(400, "bad_request", message, None)
}

fn io_failure(err: &io::Error) -> Response {
    match err.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            Response::error(408, "timeout", "the request was not received in time", None)
        }
        _ => bad("the request could not be read"),
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// `%XX` and `+` decoding of a query component; invalid escapes are kept as they are.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'+' => out.push(b' '),
            b'%' => {
                let pair = bytes
                    .get(at + 1..at + 3)
                    .and_then(|pair| std::str::from_utf8(pair).ok())
                    .and_then(|pair| u8::from_str_radix(pair, 16).ok());
                if let Some(byte) = pair {
                    out.push(byte);
                    at += 2;
                } else {
                    out.push(b'%');
                }
            }
            byte => out.push(byte),
        }
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decode(name), percent_decode(value))
        })
        .collect()
}

fn parse_head(head: &str) -> Result<Request, Response> {
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad("malformed request line"));
    };
    if !version.starts_with("HTTP/1.") {
        return Err(bad("only HTTP/1.x is supported"));
    }
    if !target.starts_with('/') {
        return Err(bad("the request target must be a path"));
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut headers = Vec::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(bad("malformed header line"));
        };
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    Ok(Request {
        method: method.to_owned(),
        path: path.to_owned(),
        query: parse_query(query),
        headers,
        body: Vec::new(),
    })
}

/// Read one request. `Expect: 100-continue` is answered before the body is read. An `Err`
/// is the answer to send instead of handling the request.
pub(crate) fn read_request<S: Read + Write>(stream: &mut S) -> Result<Request, Response> {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let late = || Response::error(408, "timeout", "the request was not received in time", None);
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0_u8; 4096];
    let head_end = loop {
        if let Some(end) = find(&buffer, b"\r\n\r\n") {
            break end;
        }
        if buffer.len() > MAX_HEAD {
            return Err(Response::error(
                431,
                "bad_request",
                "the request headers are too large",
                None,
            ));
        }
        if Instant::now() > deadline {
            return Err(late());
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err(bad("the connection closed before the request was complete")),
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(io_failure(&err)),
        }
    };
    let Ok(head) = std::str::from_utf8(&buffer[..head_end]) else {
        return Err(bad("the request headers are not UTF-8"));
    };
    let mut request = parse_head(head)?;
    if request.header("transfer-encoding").is_some() {
        return Err(Response::error(
            501,
            "bad_request",
            "Transfer-Encoding is not supported",
            Some("send the body with a Content-Length header"),
        ));
    }
    let length = match request.header("content-length") {
        None => 0,
        Some(text) => text
            .parse::<usize>()
            .map_err(|_| bad("invalid Content-Length"))?,
    };
    if length > MAX_BODY {
        return Err(Response::error(
            413,
            "too_large",
            &format!("the request body is larger than {MAX_BODY} bytes"),
            None,
        ));
    }
    let mut body = buffer.split_off(head_end + 4);
    if body.len() < length
        && request
            .header("expect")
            .is_some_and(|value| value.eq_ignore_ascii_case("100-continue"))
    {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = stream.flush();
    }
    while body.len() < length {
        if Instant::now() > deadline {
            return Err(late());
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err(bad("the connection closed before the body was complete")),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(io_failure(&err)),
        }
    }
    body.truncate(length);
    request.body = body;
    Ok(request)
}

/// Write the answer; the connection is closed by the caller.
pub(crate) fn write_response<S: Write>(stream: &mut S, response: &Response) -> io::Result<()> {
    let body = response.body.to_string();
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        response.status,
        reason(response.status),
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}
