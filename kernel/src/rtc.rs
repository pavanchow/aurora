//! Select one clock at build time. Missing or invalid time blocks certificate checks.

#[cfg(not(feature = "raspi4-ds3231"))]
mod pl031;
#[cfg(not(feature = "raspi4-ds3231"))]
pub use pl031::{init, now_unix};
#[cfg(not(feature = "raspi4-ds3231"))]
pub const NAME: &str = "PL031";

#[cfg(feature = "raspi4-ds3231")]
mod bsc;
#[cfg(feature = "raspi4-ds3231")]
mod ds3231;
#[cfg(feature = "raspi4-ds3231")]
pub use bsc::{init, now_unix};
#[cfg(feature = "raspi4-ds3231")]
pub const NAME: &str = "DS3231";
