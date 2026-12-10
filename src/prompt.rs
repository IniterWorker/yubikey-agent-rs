//! PIN prompt. Full Assuan (pinentry) and macOS JXA implementations
//! land in the prompt step; the `RealPinPrompt` type is the seam.

use zeroize::Zeroizing;

use crate::device::{DeviceError, PinPrompt};

#[derive(Default)]
pub struct RealPinPrompt {}

impl RealPinPrompt {
    pub fn new() -> Self {
        Self {}
    }
}

impl PinPrompt for RealPinPrompt {
    fn prompt(&mut self, _serial: u32, _retries: u8) -> Result<Zeroizing<Vec<u8>>, DeviceError> {
        Err(DeviceError::message("PIN prompt not implemented yet"))
    }
}
