//! Device actor: a dedicated OS thread owning the `DeviceSet`.
//!
//! All PIV operations are blocking and human-paced (PIN prompt +
//! touch), so they never run on tokio worker threads. Commands arrive
//! over an mpsc channel and run one at a time — the serialization the
//! Go implementation got from its global mutex.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc;

use log::error;
use ssh_agent_lib::proto::Identity;
use ssh_agent_lib::ssh_key::Signature;
use tokio::sync::oneshot;

use crate::device::{DeviceError, DeviceSet};

enum Cmd {
    List(oneshot::Sender<Result<Vec<Identity>, DeviceError>>),
    Sign {
        blob: Vec<u8>,
        data: Vec<u8>,
        flags: u32,
        reply: oneshot::Sender<Result<Signature, DeviceError>>,
    },
    Close(oneshot::Sender<usize>),
}

#[derive(Clone)]
pub struct ActorHandle {
    tx: mpsc::Sender<Cmd>,
}

impl ActorHandle {
    pub fn spawn(mut device_set: DeviceSet) -> Self {
        let (tx, rx) = mpsc::channel::<Cmd>();
        std::thread::Builder::new()
            .name("piv-device".into())
            .spawn(move || {
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        Cmd::List(reply) => {
                            let result = run_catching(&mut device_set, |s| s.list_identities());
                            let _ = reply.send(result);
                        }
                        Cmd::Sign {
                            blob,
                            data,
                            flags,
                            reply,
                        } => {
                            let result =
                                run_catching(&mut device_set, |s| s.sign(&blob, &data, flags));
                            let _ = reply.send(result);
                        }
                        Cmd::Close(reply) => {
                            let count = device_set.close_all();
                            let _ = reply.send(count);
                        }
                    }
                }
            })
            .expect("spawn piv-device thread");
        Self { tx }
    }

    pub async fn list(&self) -> Result<Vec<Identity>, DeviceError> {
        let (tx, rx) = oneshot::channel();
        self.send(Cmd::List(tx))?;
        rx.await
            .map_err(|_| DeviceError::message("device actor stopped"))?
    }

    pub async fn sign(
        &self,
        blob: Vec<u8>,
        data: Vec<u8>,
        flags: u32,
    ) -> Result<Signature, DeviceError> {
        let (tx, rx) = oneshot::channel();
        self.send(Cmd::Sign {
            blob,
            data,
            flags,
            reply: tx,
        })?;
        rx.await
            .map_err(|_| DeviceError::message("device actor stopped"))?
    }

    /// Drop all device sessions; returns how many were dropped.
    pub async fn close(&self) -> usize {
        let (tx, rx) = oneshot::channel();
        if self.send(Cmd::Close(tx)).is_err() {
            return 0;
        }
        rx.await.unwrap_or(0)
    }

    fn send(&self, cmd: Cmd) -> Result<(), DeviceError> {
        self.tx
            .send(cmd)
            .map_err(|_| DeviceError::message("device actor stopped"))
    }
}

/// A panic inside a device operation (e.g. an internal `expect` in the
/// `yubikey` crate) must not take the daemon down: log it, drop all
/// sessions so the next command re-ensures from clean state, and reply
/// with an error.
fn run_catching<T>(
    set: &mut DeviceSet,
    op: impl FnOnce(&mut DeviceSet) -> Result<T, DeviceError>,
) -> Result<T, DeviceError> {
    match catch_unwind(AssertUnwindSafe(|| op(set))) {
        Ok(result) => result,
        Err(_) => {
            error!("device operation panicked; dropping YubiKey sessions");
            set.close_all();
            Err(DeviceError::message("device operation failed"))
        }
    }
}
