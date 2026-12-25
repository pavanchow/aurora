//! Host-scoped network permissions, complementary to the broad CAP_NET bit.
//!
//! A session may hold broad CAP_NET (all destinations any existing command can
//! reach) or CAP_NET_SCOPED plus a small fixed allowlist. Host-named network
//! operations consult the scoped list. The table is small and allocation-free,
//! so it is cleared synchronously at session teardown/wipe.

pub const MAX_NET_GRANTS: usize = 8;
pub const NET_HOST_MAX: usize = 64;

#[derive(Clone, Copy)]
struct Grant {
    host: [u8; NET_HOST_MAX],
    host_len: u8,
    port: u16,
    active: bool,
}

const EMPTY: Grant = Grant {
    host: [0; NET_HOST_MAX],
    host_len: 0,
    port: 0,
    active: false,
};

pub struct NetGrants {
    guards: [Grant; MAX_NET_GRANTS],
}

impl NetGrants {
    pub const fn new() -> Self {
        Self {
            guards: [EMPTY; MAX_NET_GRANTS],
        }
    }

    fn valid_host(host: &str) -> bool {
        let b = host.as_bytes();
        !b.is_empty()
            && b.len() <= NET_HOST_MAX
            && b.iter()
                .all(|&c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-')
    }

    pub fn grant(&mut self, host: &str, port: u16) -> bool {
        if !Self::valid_host(host) || port == 0 {
            return false;
        }
        let hb = host.as_bytes();
        let mut empty = None;
        for (i, g) in self.guards.iter_mut().enumerate() {
            if g.active && g.port == port && hb.eq_ignore_ascii_case(&g.host[..g.host_len as usize])
            {
                return true;
            }
            if !g.active && empty.is_none() {
                empty = Some(i);
            }
        }
        let Some(i) = empty else { return false };
        let g = &mut self.guards[i];
        g.host = [0; NET_HOST_MAX];
        g.host[..hb.len()].copy_from_slice(hb);
        g.host_len = hb.len() as u8;
        g.port = port;
        g.active = true;
        true
    }

    pub fn contains(&self, host: &str, port: u16) -> bool {
        self.guards.iter().any(|g| {
            g.active
                && g.port == port
                && host
                    .as_bytes()
                    .eq_ignore_ascii_case(&g.host[..g.host_len as usize])
        })
    }

    /// Port-independent host match for ICMP, which has no port.
    pub fn contains_host(&self, host: &str) -> bool {
        self.guards.iter().any(|g| {
            g.active && host.as_bytes().eq_ignore_ascii_case(&g.host[..g.host_len as usize])
        })
    }

    pub fn clear(&mut self) {
        for g in self.guards.iter_mut() {
            crate::zeroize::bytes(&mut g.host);
            *g = EMPTY;
        }
    }
}

impl Default for NetGrants {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_and_port_must_both_match() {
        let mut n = NetGrants::new();
        assert!(n.grant("api.example.com", 443));
        assert!(n.contains("API.EXAMPLE.COM", 443));
        assert!(!n.contains("api.example.com", 444));
        assert!(!n.contains("other.example.com", 443));
        assert!(n.contains_host("API.EXAMPLE.COM"));
        assert!(!n.contains_host("other.example.com"));
    }

    #[test]
    fn grants_are_bounded_and_clearable() {
        let mut n = NetGrants::new();
        for i in 0..MAX_NET_GRANTS {
            assert!(n.grant(&alloc::format!("h{}.example.com", i), 443));
        }
        assert!(!n.grant("overflow.example.com", 443));
        n.clear();
        assert!(!n.contains("h0.example.com", 443));
    }

    #[test]
    fn invalid_hosts_do_not_grant() {
        let mut n = NetGrants::new();
        assert!(!n.grant("", 443));
        assert!(!n.grant("a b.example", 443));
        assert!(!n.grant("a@example.com", 443));
        assert!(!n.grant("example.com", 0));
    }
}
