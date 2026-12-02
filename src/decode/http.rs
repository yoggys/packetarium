//! HTTP/1.x message parsing (request/response heads, Content-Length and chunked bodies).

const METHODS: &[&str] = &["GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "];

pub fn looks_like_http(b: &[u8]) -> bool {
    METHODS.iter().any(|m| b.starts_with(m.as_bytes())) || b.starts_with(b"HTTP/1.")
}

#[derive(Clone, Debug, Default)]
pub struct Head {
    pub first_line: String,
    pub headers: Vec<(String, String)>,
    /// Length of the head including the blank line, if the head is complete.
    pub len: Option<usize>,
}

#[derive(Clone, Debug, Default)]
pub struct Message {
    pub first_line: String,
    pub headers: Vec<(String, String)>,
    /// Body after transfer decoding (chunked removed), still content-encoded.
    pub body: Vec<u8>,
    pub complete: bool,
    pub is_request: bool,
    pub chunked: bool,
}

impl Message {
    pub fn method(&self) -> String {
        if self.is_request {
            self.first_line.split(' ').next().unwrap_or("").to_string()
        } else {
            String::new()
        }
    }
    pub fn status(&self) -> Option<u16> {
        status_of(&self.first_line)
    }
}

pub fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

fn status_of(first_line: &str) -> Option<u16> {
    if !first_line.starts_with("HTTP/") {
        return None;
    }
    first_line.split(' ').nth(1)?.parse().ok()
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Parse a message head. Headers are returned even when the blank line that ends
/// the head has not arrived yet (useful for single-packet previews).
pub fn parse_head_lenient(b: &[u8]) -> Option<Head> {
    if !looks_like_http(b) {
        return None;
    }
    let (head_bytes, len) = match find(b, b"\r\n\r\n") {
        Some(i) => (&b[..i], Some(i + 4)),
        None => (b, None),
    };
    let text = String::from_utf8_lossy(head_bytes);
    let mut lines = text.split("\r\n");
    let first_line = lines.next()?.trim_end().to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Some(Head { first_line, headers, len })
}

/// Remove chunked transfer encoding. Returns (body, bytes consumed, complete).
pub fn dechunk(b: &[u8]) -> (Vec<u8>, usize, bool) {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let Some(line_len) = find(&b[pos..], b"\r\n") else {
            return (out, b.len(), false);
        };
        let line = String::from_utf8_lossy(&b[pos..pos + line_len]);
        let size_str = line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_str, 16) else {
            return (out, pos, false);
        };
        pos += line_len + 2;
        if size == 0 {
            // Optional trailers, terminated by an empty line.
            loop {
                match find(&b[pos..], b"\r\n") {
                    Some(0) => return (out, pos + 2, true),
                    Some(n) => pos += n + 2,
                    None => return (out, b.len(), true),
                }
            }
        }
        if pos + size > b.len() {
            out.extend_from_slice(&b[pos..]);
            return (out, b.len(), false);
        }
        out.extend_from_slice(&b[pos..pos + size]);
        pos += size;
        if b[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else if pos >= b.len() {
            return (out, pos, false);
        }
    }
}

/// Parse consecutive HTTP messages from one direction of a reassembled stream.
/// `request_methods` (for responses) lets us know when a response to HEAD has no body.
pub fn parse_stream(b: &[u8], request_methods: &[String]) -> (Vec<Message>, usize) {
    let (msgs, used) = parse_stream_at(b, request_methods);
    (msgs.into_iter().map(|(_, m)| m).collect(), used)
}

/// Like [`parse_stream`], with where each message starts in `b`.
pub fn parse_stream_at(b: &[u8], request_methods: &[String]) -> (Vec<(usize, Message)>, usize) {
    let mut out: Vec<(usize, Message)> = Vec::new();
    let mut pos = 0;
    while pos < b.len() {
        let start = pos;
        let rest = &b[pos..];
        if !looks_like_http(rest) {
            break;
        }
        let head = match parse_head_lenient(rest) {
            Some(h) => h,
            None => break,
        };
        let is_request = !head.first_line.starts_with("HTTP/");
        let mut msg = Message { first_line: head.first_line.clone(), headers: head.headers.clone(), is_request, ..Default::default() };
        let Some(hlen) = head.len else {
            // Head not complete yet.
            out.push((start, msg));
            pos = b.len();
            break;
        };
        let status = status_of(&head.first_line).unwrap_or(0);
        let resp_index = out.iter().filter(|(_, m)| !m.is_request && m.status().is_none_or(|s| s >= 200)).count();
        let no_body = !is_request
            && ((100..200).contains(&status)
                || status == 204
                || status == 304
                || request_methods.get(resp_index).is_some_and(|m| m == "HEAD"));
        let te = header(&msg.headers, "transfer-encoding").unwrap_or("").to_ascii_lowercase();
        let cl = header(&msg.headers, "content-length").and_then(|v| v.trim().parse::<usize>().ok());

        if no_body {
            msg.complete = true;
            pos += hlen;
        } else if te.contains("chunked") {
            let (body, used, complete) = dechunk(&rest[hlen..]);
            msg.body = body;
            msg.complete = complete;
            msg.chunked = true;
            pos += hlen + used;
        } else if let Some(cl) = cl {
            let avail = rest.len() - hlen;
            let take = cl.min(avail);
            msg.body = rest[hlen..hlen + take].to_vec();
            msg.complete = take == cl;
            pos += hlen + take;
        } else if is_request {
            msg.complete = true;
            pos += hlen;
        } else {
            // Body runs until the connection closes.
            msg.body = rest[hlen..].to_vec();
            msg.complete = true;
            pos = b.len();
        }
        let complete = msg.complete;
        let switching = status == 101;
        out.push((start, msg));
        if !complete || switching {
            break;
        }
    }
    (out, pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_length_and_keepalive() {
        let data = b"GET / HTTP/1.1\r\nHost: a\r\n\r\nPOST /p HTTP/1.1\r\nContent-Length: 3\r\n\r\nabcGET /z HTTP/1.1\r\n\r\n";
        let (m, used) = parse_stream(data, &[]);
        assert_eq!(m.len(), 3);
        assert_eq!(m[1].body, b"abc");
        assert_eq!(m[2].first_line, "GET /z HTTP/1.1");
        assert_eq!(used, data.len());
    }

    #[test]
    fn chunked_response() {
        let data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n";
        let (m, _) = parse_stream(data, &[]);
        assert_eq!(m.len(), 1);
        assert!(m[0].complete);
        assert_eq!(m[0].body, b"hello world");
    }

    #[test]
    fn head_response_has_no_body() {
        let data = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nHTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno";
        let (m, _) = parse_stream(data, &["HEAD".into(), "GET".into()]);
        assert_eq!(m.len(), 2);
        assert!(m[0].body.is_empty());
        assert_eq!(m[1].body, b"no");
    }

    #[test]
    fn incomplete_body() {
        let data = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc";
        let (m, _) = parse_stream(data, &[]);
        assert!(!m[0].complete);
        assert_eq!(m[0].body, b"abc");
    }
}
