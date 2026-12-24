#![allow(dead_code)]
//! Host-bound secret-use grants.
//!
//! A grant binds a vault key name to one destination host and port. A caller can
//! ask the kernel to use the secret for a request to that destination without
//! receiving the plaintext. This module is pure policy so the host tests exercise
//! the exact boundary the kernel enforces.

pub const MAX_GRANTS: usize = 8;
pub const MAX_KEY: usize = 32;
pub const MAX_HOST: usize = 64;

#[derive(Clone, Copy)]
struct Grant {
    key: [u8; MAX_KEY],
    key_len: u8,
    host: [u8; MAX_HOST],
    host_len: u8,
    port: u16,
    active: bool,
}

const EMPTY_GRANT: Grant = Grant {
    key: [0; MAX_KEY],
    key_len: 0,
    host: [0; MAX_HOST],
    host_len: 0,
    port: 0,
    active: false,
};

pub struct Broker {
    grants: [Grant; MAX_GRANTS],
}

impl Broker {
    pub const fn new() -> Self {
        Self {
            grants: [EMPTY_GRANT; MAX_GRANTS],
        }
    }

    fn valid_host(host: &str) -> bool {
        let b = host.as_bytes();
        if b.is_empty() || b.len() > MAX_HOST {
            return false;
        }
        b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-')
    }

    /// Create or replace the grant for `key`. The same key can only have one
    /// destination at a time, so re-granting atomically moves it.
    pub fn grant(&mut self, key: &str, host: &str, port: u16) -> bool {
        let kb = key.as_bytes();
        if kb.is_empty() || kb.len() > MAX_KEY || !Self::valid_host(host) || port == 0 {
            return false;
        }
        let hb = host.as_bytes();
        let mut slot = None;
        let mut empty = None;
        for (i, g) in self.grants.iter().enumerate() {
            if g.active && &g.key[..g.key_len as usize] == kb {
                slot = Some(i);
                break;
            }
            if !g.active && empty.is_none() {
                empty = Some(i);
            }
        }
        let i = match slot.or(empty) {
            Some(i) => i,
            None => return false,
        };
        let g = &mut self.grants[i];
        g.key = [0; MAX_KEY];
        g.host = [0; MAX_HOST];
        g.key[..kb.len()].copy_from_slice(kb);
        g.key_len = kb.len() as u8;
        g.host[..hb.len()].copy_from_slice(hb);
        g.host_len = hb.len() as u8;
        g.port = port;
        g.active = true;
        true
    }

    pub fn revoke(&mut self, key: &str) -> bool {
        let kb = key.as_bytes();
        for g in self.grants.iter_mut() {
            if g.active && &g.key[..g.key_len as usize] == kb {
                crate::zeroize::bytes(&mut g.key);
                crate::zeroize::bytes(&mut g.host);
                *g = EMPTY_GRANT;
                return true;
            }
        }
        false
    }

    /// True only for the exact key, exact host (ASCII case-insensitive DNS), and
    /// exact port that were granted.
    pub fn authorize(&self, key: &str, host: &str, port: u16) -> bool {
        let kb = key.as_bytes();
        for g in self.grants.iter() {
            if g.active
                && &g.key[..g.key_len as usize] == kb
                && g.port == port
                && host
                    .as_bytes()
                    .eq_ignore_ascii_case(&g.host[..g.host_len as usize])
            {
                return true;
            }
        }
        false
    }

    pub fn clear(&mut self) {
        for g in self.grants.iter_mut() {
            crate::zeroize::bytes(&mut g.key);
            crate::zeroize::bytes(&mut g.host);
            *g = EMPTY_GRANT;
        }
    }
}

impl Default for Broker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_authorizes_only_the_bound_destination() {
        let mut b = Broker::new();
        assert!(b.grant("api-key", "api.example.com", 443));
        assert!(b.authorize("api-key", "api.example.com", 443));
        assert!(b.authorize("api-key", "API.EXAMPLE.COM", 443));
        assert!(!b.authorize("api-key", "evil.example", 443));
        assert!(!b.authorize("api-key", "api.example.com", 8443));
        assert!(!b.authorize("other", "api.example.com", 443));
    }

    #[test]
    fn regranting_moves_the_key_and_revoke_clears_it() {
        let mut b = Broker::new();
        assert!(b.grant("k", "a.example", 443));
        assert!(b.grant("k", "b.example", 443));
        assert!(!b.authorize("k", "a.example", 443));
        assert!(b.authorize("k", "b.example", 443));
        assert!(b.revoke("k"));
        assert!(!b.authorize("k", "b.example", 443));
    }

    #[test]
    fn invalid_hosts_and_port_are_rejected() {
        let mut b = Broker::new();
        assert!(!b.grant("k", "", 443));
        assert!(!b.grant("k", "evil\r\nHost", 443));
        assert!(!b.grant("k", "user@example.com", 443));
        assert!(!b.grant("k", "example.com", 0));
        assert!(!b.grant("", "example.com", 443));
    }

    #[test]
    fn the_grant_table_is_bounded() {
        let mut b = Broker::new();
        for i in 0..MAX_GRANTS {
            assert!(b.grant(&alloc::format!("k{}", i), "example.com", 443));
        }
        assert!(!b.grant("overflow", "example.com", 443));
        assert!(b.grant("k0", "elsewhere.example", 443));
        b.clear();
        assert!(!b.authorize("k0", "elsewhere.example", 443));
    }
}
