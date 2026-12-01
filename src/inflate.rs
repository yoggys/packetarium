//! HTTP Content-Encoding decompression (gzip / deflate / brotli).

use std::io::Read;

const MAX_OUT: u64 = 64 * 1024 * 1024;

/// Returns the decompressed body, or a partial result for a truncated body.
pub fn inflate(encoding: &str, data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    match encoding.trim() {
        "gzip" | "x-gzip" => {
            let _ = flate2::read::MultiGzDecoder::new(data).take(MAX_OUT).read_to_end(&mut out);
        }
        "deflate" => {
            // "deflate" is supposed to be zlib-wrapped, but raw deflate is common too.
            if flate2::read::ZlibDecoder::new(data).take(MAX_OUT).read_to_end(&mut out).is_err() && out.is_empty() {
                out.clear();
                let _ = flate2::read::DeflateDecoder::new(data).take(MAX_OUT).read_to_end(&mut out);
            }
        }
        "br" => {
            let _ = brotli::Decompressor::new(data, 4096).take(MAX_OUT).read_to_end(&mut out);
        }
        _ => return None,
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Raw-deflate decompressor that keeps its window between messages
/// (WebSocket permessage-deflate). Each call gets one message's payload.
pub fn raw_inflater() -> crate::decode::RawInflater {
    let mut d = flate2::Decompress::new(false);
    Box::new(move |payload: &[u8]| {
        let mut input = payload.to_vec();
        input.extend_from_slice(&[0, 0, 0xff, 0xff]);
        let mut out: Vec<u8> = Vec::with_capacity(payload.len() * 4 + 256);
        let start = d.total_in();
        loop {
            if out.len() == out.capacity() {
                out.reserve(out.capacity().max(4096));
            }
            let used = (d.total_in() - start) as usize;
            let before = out.len();
            match d.decompress_vec(&input[used..], &mut out, flate2::FlushDecompress::Sync) {
                Ok(flate2::Status::StreamEnd) => break,
                Ok(_) => {}
                Err(_) => return None,
            }
            let used_now = (d.total_in() - start) as usize;
            let all_in = used_now >= input.len();
            if (all_in && out.len() < out.capacity()) || (used_now == used && out.len() == before) || out.len() as u64 > MAX_OUT {
                break;
            }
        }
        Some(out)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn brotli_body() {
        let text = b"hello brotli, hello brotli, hello brotli";
        let mut packed = Vec::new();
        {
            let mut w = brotli::CompressorWriter::new(&mut packed, 4096, 5, 22);
            w.write_all(text).unwrap();
        }
        assert_eq!(inflate("br", &packed).as_deref(), Some(&text[..]));
    }

    #[test]
    fn unknown_encoding() {
        assert_eq!(inflate("zstd", b"abc"), None);
    }
}
