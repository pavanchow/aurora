//! Only the boot CPU's timer may touch the device. Peers publish scalar requests.
use super::service_state::Mailbox;
use crate::session::{self, CAP_COMPUTE, CAP_TIME};

pub(super) use super::service_state::{CANCEL, CLOCK};

pub(super) fn grants(caps: u32) -> [bool; 2] {
    [
        !cfg!(feature = "raspi4") && caps & CAP_TIME != 0,
        caps & CAP_COMPUTE != 0,
    ]
}

fn clock() -> Option<u32> {
    #[cfg(not(feature = "raspi4"))]
    {
        crate::rtc::now_unix()?.try_into().ok()
    }
    #[cfg(feature = "raspi4")]
    {
        None
    }
}

pub(super) fn issue(mailbox: &Mailbox) {
    mailbox.issue(
        grants(session::task_caps()),
        clock,
        cfg!(feature = "smp-stop-test"),
    );
}
