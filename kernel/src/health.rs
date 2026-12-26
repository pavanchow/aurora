//! Fixed one-shot policy. The only external input after sealing is PERFORM.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Unprovisioned,
    Sealed,
    Consumed,
    Executing,
    ResultFixed,
    Quiescing,
    Scrubbed,
    Terminated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Healthy,
    Unhealthy,
    Denied,
    Unavailable,
}

impl Decision {
    pub fn label(self) -> &'static str {
        match self {
            Self::Healthy => "HEALTHY",
            Self::Unhealthy => "UNHEALTHY",
            Self::Denied => "DENIED",
            Self::Unavailable => "UNAVAILABLE",
        }
    }

    pub fn response(status: u16, body: &[u8]) -> Self {
        match (status, body) {
            (200, b"deployment:ready\n") => Self::Healthy,
            (200, b"deployment:down\n") => Self::Unhealthy,
            _ => Self::Unavailable,
        }
    }
}

pub struct Session {
    stage: Stage,
    port: u16,
    allowed: bool,
}

impl Session {
    pub fn new() -> Self {
        Self {
            stage: Stage::Unprovisioned,
            port: 0,
            allowed: false,
        }
    }

    pub fn seal(&mut self, policy: u8, port: u16, allowed: bool) -> bool {
        if self.stage != Stage::Unprovisioned || policy != 1 || port == 0 {
            return false;
        }
        self.port = port;
        self.allowed = allowed;
        self.stage = Stage::Sealed;
        true
    }

    pub fn perform(&mut self, query: impl FnOnce(u16) -> Option<Decision>) -> Decision {
        if self.stage != Stage::Sealed {
            return Decision::Denied;
        }
        self.stage = Stage::Consumed;
        let port = core::mem::take(&mut self.port);
        let allowed = core::mem::take(&mut self.allowed);
        self.stage = Stage::Executing;
        let result = if allowed {
            query(port).unwrap_or(Decision::Unavailable)
        } else {
            Decision::Denied
        };
        self.stage = Stage::ResultFixed;
        result
    }

    pub fn advance(&mut self, next: Stage) -> bool {
        self.stage.advance(next)
    }
}

impl Stage {
    pub fn advance(&mut self, next: Self) -> bool {
        use Stage::*;
        if !matches!(
            (*self, next),
            (ResultFixed, Quiescing) | (Quiescing, Scrubbed) | (Scrubbed, Terminated)
        ) {
            return false;
        }
        *self = next;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::{Decision::*, Stage::*, *};

    #[test]
    fn seal_once_and_require_ordered_teardown() {
        let mut s = Session::new();
        assert_eq!(s.perform(|_| panic!()), Denied);
        assert!(!s.seal(2, 443, true));
        assert!(!s.seal(1, 0, true));
        assert!(s.seal(1, 443, true));
        assert!(!s.seal(1, 444, false));
        assert!(!s.advance(Quiescing));
        assert_eq!(
            s.perform(|port| {
                assert_eq!(port, 443);
                Some(Healthy)
            }),
            Healthy
        );
        assert!(!s.advance(Scrubbed));
        assert!(s.advance(Quiescing));
        assert!(!s.advance(Terminated));
        assert!(s.advance(Scrubbed));
        assert!(s.advance(Terminated));
        assert!(!s.advance(Terminated));
        assert!(!s.seal(1, 443, true));
        assert_eq!(s.perform(|_| panic!()), Denied);
    }

    #[test]
    fn denial_and_timeout_cannot_restore_authority() {
        for allowed in [true, false] {
            let mut s = Session::new();
            assert!(s.seal(1, 443, allowed));
            let first = s.perform(|_| {
                assert!(allowed);
                None
            });
            assert_eq!(first, if allowed { Unavailable } else { Denied });
            assert_eq!(s.perform(|_| panic!()), Denied);
            assert_eq!(s.stage, ResultFixed);
            assert!(s.advance(Quiescing));
        }
    }

    #[test]
    fn only_exact_authenticated_representations_map_to_health() {
        assert_eq!(Decision::response(200, b"deployment:ready\n"), Healthy);
        assert_eq!(Decision::response(200, b"deployment:down\n"), Unhealthy);
        assert_eq!(Decision::response(403, b"deployment:down\n"), Unavailable);
        assert_eq!(
            Decision::response(200, b"deployment:ready\nextra"),
            Unavailable
        );
        assert_eq!(
            [Healthy, Unhealthy, Denied, Unavailable].map(Decision::label),
            ["HEALTHY", "UNHEALTHY", "DENIED", "UNAVAILABLE"]
        );
    }
}
