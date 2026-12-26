use super::{https_get, init, nb, next_hop_mac, TlsPolicy, GW_IP, MAX_VAL};
use crate::{health::Decision, session, zeroize::Zeroizing};

const KEY: &str = "health";
const PATH: &str = "/health";
const LIMIT: u32 = 512;

fn destination() -> alloc::string::String {
    let [a, b, c, d] = GW_IP;
    alloc::format!("{a}.{b}.{c}.{d}")
}

pub fn provision(port: u16, token: &[u8], allowed: bool) -> bool {
    if !token.iter().all(u8::is_ascii_hexdigit) || !session::provision(KEY, token) {
        return false;
    }
    let host = destination();
    !allowed
        || (session::grant_net_host(&host, port)
            && session::grant_secret_use(KEY, &host, port, Some(PATH), Some(LIMIT)))
}

pub fn query(port: u16) -> Option<Decision> {
    let host = destination();
    if !session::net_allowed(&host, port) {
        return Some(Decision::Denied);
    }
    let mut secret = Zeroizing::new([0u8; MAX_VAL]);
    let Some((n, limit)) = session::copy_authorized_secret(KEY, &host, port, PATH, &mut secret)
    else {
        return Some(Decision::Denied);
    };
    session::revoke_secret_use(KEY);
    if n != 32 || limit != LIMIT || !init() {
        return None;
    }
    let mut header = Zeroizing::new([0u8; 54]);
    header[..22].copy_from_slice(b"Authorization: Bearer ");
    header[22..].copy_from_slice(&secret[..n]);
    drop(secret);
    let mac = next_hop_mac(GW_IP)?;
    let (status, offset, total) = https_get(
        GW_IP,
        mac,
        port,
        &host,
        PATH,
        TlsPolicy::default(),
        Some(&header[..]),
    )?;
    if total > limit as usize {
        return None;
    }
    let body = unsafe { &(&(*nb()).body)[offset..total] };
    Some(Decision::response(status, body))
}
