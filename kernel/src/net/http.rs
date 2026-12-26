//! HTTP client helper state: response completion (framing and bounds checks)
//! and the fixed-buffer request writer used by both plain HTTP and HTTPS GETs.
//!
//! Pure wire parsing stays in `proto.rs`; this module owns the stateful checks
//! that touch the netbuf response.

use crate::{println, proto};

use super::nb;

/// Parse the complete response, decoding an HTTP/1.1 chunked body in place when
/// `Transfer-Encoding: chunked` is present. The returned total reflects the
/// decoded body length.
pub(super) fn finish_http_response(total: usize, saw_close_notify: bool) -> Option<(u16, usize, usize)> {
    let resp = unsafe { &mut (&mut (*nb()).body)[..total] };
    finish(resp, saw_close_notify)
}

pub(super) fn finish(resp: &mut [u8], saw_close_notify: bool) -> Option<(u16, usize, usize)> {
    let total = resp.len();
    let (status, body_off, chunked, declared_len) = {
        let (status, body_off) = proto::parse_http_response(resp)?;
        if !proto::validate_http_headers(resp, body_off) {
            return None;
        }
        let declared_len = match proto::http_content_length(resp, body_off) {
            None => None,
            Some(Some(n)) => Some(n),
            Some(None) => return None,
        };
        (
            status,
            body_off,
            proto::is_chunked_transfer(resp, body_off),
            declared_len,
        )
    };
    if (100..200).contains(&status) {
        // Interim responses are not implemented; never treat one as final.
        return None;
    }
    if !chunked {
        if let Some(n) = declared_len {
            if total.saturating_sub(body_off) != n {
                println!("[http] Content-Length does not match received body");
                return None;
            }
        } else if status != 204 && status != 304 && !saw_close_notify {
            // A bare FIN/RST/timeout cannot be distinguished from a truncated
            // body. Only a TLS close_notify authenticates a close-delimited end.
            println!("[http] refusing response without Content-Length, chunked framing, or TLS close_notify");
            return None;
        }
        return Some((status, body_off, total));
    }
    let body = &mut resp[body_off..total];
    let decoded = proto::decode_chunked_in_place(body)?;
    Some((status, body_off, body_off + decoded))
}

/// Small fixed-buffer writer for building the HTTP request without the heap.
pub(super) struct ReqWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
    overflow: bool,
}

impl<'a> ReqWriter<'a> {
    pub(super) fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            overflow: false,
        }
    }
    pub(super) fn put(&mut self, bytes: &[u8]) {
        let remain = self.buf.len().saturating_sub(self.pos);
        if bytes.len() > remain {
            self.overflow = true;
            // This buffer can hold a Bearer header for fetch-with. Erase every
            // partial byte immediately, not only at the normal path's cleanup:
            // callers can return early as soon as they see the overflow flag.
            crate::zeroize::bytes(self.buf);
            return;
        }
        self.buf[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
        self.pos += bytes.len();
    }
    pub(super) fn overflowed(&self) -> bool {
        self.overflow
    }
    pub(super) fn len(&self) -> usize {
        self.pos
    }
}
