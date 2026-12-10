//! Touch notification: warn the user after 5s that the YubiKey is
//! waiting for a touch (mirrors the Go `time.Timer` around signing).

#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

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

/// Real desktop-notification timer thread.
#[derive(Default)]
pub struct TouchNotifier {
    cancel: Option<mpsc::Sender<()>>,
}

impl TouchNotifier {
    pub fn new() -> Self {
        Self { cancel: None }
    }

    fn stop(&mut self) {
        // Dropping the sender wakes the timer thread with a disconnect,
        // which it treats as cancellation.
        self.cancel.take();
    }
}

impl TouchNotify for TouchNotifier {
    fn arm(&mut self) {
        self.stop();
        let (tx, rx) = mpsc::channel::<()>();
        self.cancel = Some(tx);
        std::thread::spawn(move || {
            if let Err(mpsc::RecvTimeoutError::Timeout) = rx.recv_timeout(Duration::from_secs(5)) {
                show_notification("Waiting for YubiKey touch...");
            }
        });
    }

    fn pause(&mut self) {
        self.stop();
    }

    fn resume(&mut self) {
        self.arm();
    }

    fn disarm(&mut self) {
        self.stop();
    }
}

fn show_notification(message: &str) {
    #[cfg(target_os = "macos")]
    {
        let message = message.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!("display notification \"{message}\" with title \"yubikey-agent\"");
        let _ = Command::new("osascript").args(["-e", &script]).status();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("notify-send")
            .args(["-i", "dialog-password", "yubikey-agent", message])
            .status();
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = message;
    }
}
