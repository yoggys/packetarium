//! "Copy as curl": the HTTP requests of a conversation as curl commands, so
//! they can be replayed or shared.

use super::{http, http2};

/// Headers curl sets by itself (or that would break a replay).
const SKIP: &[&str] = &["host", "content-length", "transfer-encoding", "connection", "accept-encoding"];

/// One curl command per HTTP request in a conversation: HTTP/1.x, or HTTP/2
/// when the client side starts with its preface. `host` is used for requests
/// without a Host header; `https` picks the URL scheme.
pub fn commands(client: &[u8], server: &[u8], https: bool, host: &str) -> Vec<String> {
    let requests: Vec<http::Message> = if http2::looks_like_h2(client) {
        http2::exchanges(client, server).0.into_iter().filter_map(|e| e.request).collect()
    } else {
        http::parse_stream(client, &[]).0.into_iter().filter(|m| m.is_request).collect()
    };
    requests.iter().filter_map(|m| command(m, https, host)).collect()
}

/// A single request as a curl command, quoted for a POSIX shell (bash, zsh).
pub fn command(m: &http::Message, https: bool, host: &str) -> Option<String> {
    if !m.is_request {
        return None;
    }
    let mut words = m.first_line.split(' ');
    let method = words.next().filter(|w| !w.is_empty())?;
    let target = words.next().unwrap_or("/");
    if method == "CONNECT" {
        return None;
    }
    let url = if target.starts_with("http://") || target.starts_with("https://") {
        target.to_string()
    } else {
        let host = http::header(&m.headers, "host").map(str::trim).filter(|h| !h.is_empty()).unwrap_or(host);
        format!("{}://{host}{target}", if https { "https" } else { "http" })
    };
    let text_body = std::str::from_utf8(&m.body).ok().filter(|b| !b.is_empty());
    let mut args = vec![quote(&url)];
    match (method, text_body.is_some()) {
        ("GET", false) | ("POST", true) => {}
        ("HEAD", _) => args.push("--head".into()),
        _ => args.push(format!("-X {}", quote(method))),
    }
    for (k, v) in &m.headers {
        if !SKIP.iter().any(|s| k.eq_ignore_ascii_case(s)) {
            args.push(format!("-H {}", quote(&format!("{k}: {v}"))));
        }
    }
    if http::header(&m.headers, "accept-encoding").is_some() {
        args.push("--compressed".into());
    }
    let mut note = String::new();
    if !m.body.is_empty() {
        match text_body {
            Some(b) => args.push(format!("--data-raw {}", quote(b))),
            None => note = format!("\n# the {}-byte binary body is not included", m.body.len()),
        }
        if !m.complete {
            note.push_str("\n# the body was not fully captured");
        }
    }
    Some(format!("curl {}{note}", args.join(" \\\n  ")))
}

/// Single-quote a shell word unless it is made only of safe characters.
fn quote(s: &str) -> String {
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_./:=@%+,".contains(&b)) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_with_headers() {
        let req = b"GET /a?b=1&c=2 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test/1.0\r\nAccept-Encoding: gzip, br\r\n\r\n";
        let c = commands(req, b"", true, "10.0.0.1:443");
        assert_eq!(c, vec!["curl 'https://example.com/a?b=1&c=2' \\\n  -H 'User-Agent: test/1.0' \\\n  --compressed".to_string()]);
    }

    #[test]
    fn post_body_is_quoted() {
        let req =
            b"POST /api HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nContent-Length: 12\r\n\r\n{\"a\":\"it's\"}";
        let c = commands(req, b"", false, "10.0.0.1:80");
        assert_eq!(
            c,
            vec![
                "curl http://example.com/api \\\n  -H 'Content-Type: application/json' \\\n  --data-raw '{\"a\":\"it'\\''s\"}'".to_string()
            ]
        );
    }

    #[test]
    fn several_requests_and_fallback_host() {
        let req = b"PUT /x HTTP/1.1\r\nContent-Length: 2\r\n\r\nhiDELETE /y HTTP/1.1\r\n\r\n";
        let c = commands(req, b"", false, "10.0.0.1:8080");
        assert_eq!(
            c,
            vec![
                "curl http://10.0.0.1:8080/x \\\n  -X PUT \\\n  --data-raw hi".to_string(),
                "curl http://10.0.0.1:8080/y \\\n  -X DELETE".to_string(),
            ]
        );
    }

    #[test]
    fn at_sign_body_is_not_a_file() {
        // `--data-binary @x` would upload the file x; `--data-raw` sends the text.
        let req = b"POST /f HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\n@x";
        assert_eq!(commands(req, b"", false, "h"), vec!["curl http://h/f \\\n  --data-raw @x".to_string()]);
    }

    #[test]
    fn binary_body_is_left_out() {
        let req = b"POST /up HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\n\xff\x00\xfe";
        let c = commands(req, b"", false, "h");
        assert_eq!(c, vec!["curl http://h/up \\\n  -X POST\n# the 3-byte binary body is not included".to_string()]);
    }

    #[test]
    fn not_http() {
        assert!(commands(b"\x16\x03\x01\x00", b"", true, "h").is_empty());
    }
}
