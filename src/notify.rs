//! Touch notification: warn the user after 5s that the YubiKey is
//! waiting for a touch. Full implementation lands with the prompt step;
//! the trait is the seam the device layer codes against.

/// Touch-notification timer control, mirroring the Go implementation's
/// `time.Timer` dance around signing and PIN entry.
pub trait TouchNotify: Send {
    /// Start the 5-second countdown to showing the notification.
    fn arm(&mut self);
    /// Cancel a pending countdown (used while the PIN prompt is up).
    fn pause(&mut self);
    /// Restart the countdown after a pause.
    fn resume(&mut self);
    /// Cancel the countdown; the operation finished.
    fn disarm(&mut self);
}

/// Real desktop-notification timer (implemented in the prompt step).
#[derive(Default)]
pub struct TouchNotifier {}

impl TouchNotifier {
    pub fn new() -> Self {
        Self {}
    }
}

impl TouchNotify for TouchNotifier {
    fn arm(&mut self) {}
    fn pause(&mut self) {}
    fn resume(&mut self) {}
    fn disarm(&mut self) {}
}
