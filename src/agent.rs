//! ssh-agent protocol surface (`ssh-agent-lib` `Session`) and the
//! agent-mode server loop (socket lifecycle + SIGHUP release).

use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use log::{error, info};
use ssh_agent_lib::agent::Session;
use ssh_agent_lib::async_trait;
use ssh_agent_lib::error::AgentError;
use ssh_agent_lib::proto::{Extension, Identity, SignRequest};
use ssh_agent_lib::ssh_encoding::Encode;
use ssh_agent_lib::ssh_key::Signature;
use yubikey::piv::SlotId;

use crate::actor::ActorHandle;
use crate::device::{DeviceSet, PcscFactory};
use crate::notify::TouchNotifier;
use crate::prompt::RealPinPrompt;

/// Per-connection agent session; cloned by the library for each
/// accepted connection, all clones share one device actor.
#[derive(Clone)]
pub struct AgentSession {
    actor: ActorHandle,
}

impl AgentSession {
    pub fn new(actor: ActorHandle) -> Self {
        Self { actor }
    }
}

#[async_trait]
impl Session for AgentSession {
    async fn request_identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        self.actor.list().await.map_err(|e| {
            error!("Failed to list identities: {e}");
            AgentError::Failure
        })
    }

    async fn sign(&mut self, request: SignRequest) -> Result<Signature, AgentError> {
        let mut blob = Vec::new();
        request
            .credential
            .key_data()
            .encode(&mut blob)
            .map_err(|_| AgentError::Failure)?;
        self.actor
            .sign(blob, request.data, request.flags)
            .await
            .map_err(|e| {
                error!("Failed to sign: {e}");
                AgentError::Failure
            })
    }

    async fn remove_all_identities(&mut self) -> Result<(), AgentError> {
        // This is how `ssh-add -D` releases the YubiKey for other apps.
        if self.actor.close().await > 0 {
            info!("ssh-add -D: dropping YubiKey session(s)...");
        }
        Ok(())
    }

    async fn extension(&mut self, _extension: Extension) -> Result<Option<Extension>, AgentError> {
        Err(AgentError::ExtensionFailure)
    }

    // All other operations (add/remove/lock/unlock/smartcard) keep the
    // library defaults, which answer with generic agent failure —
    // the classic unsupported-operation behavior.
}

/// Build a production session (PC/SC factory, real PIN prompt, real
/// touch notifier) and its actor handle.
pub fn build_session(
    serial_filter: Option<u32>,
    slots: Vec<SlotId>,
    slot_labels: Vec<(SlotId, String)>,
    pinentry_program: Option<PathBuf>,
) -> (AgentSession, ActorHandle) {
    let prompt = match pinentry_program {
        Some(program) => RealPinPrompt::with_program_override(program),
        None => RealPinPrompt::new(),
    };
    let set = DeviceSet::new(
        Box::new(PcscFactory),
        serial_filter,
        slots,
        Box::new(prompt),
        Box::new(TouchNotifier::new()),
    )
    .with_slot_labels(slot_labels);
    let actor = ActorHandle::spawn(set);
    (AgentSession::new(actor.clone()), actor)
}

/// SIGHUP (Unix): drop held sessions so other applications can use the
/// YubiKey, keep the daemon running. Wired to `systemctl reload`.
#[cfg(unix)]
fn spawn_sighup_handler(actor: ActorHandle) {
    tokio::spawn(async move {
        let mut signal = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        {
            Ok(s) => s,
            Err(e) => {
                error!("Failed to install SIGHUP handler: {e}");
                return;
            }
        };
        while signal.recv().await.is_some() {
            if actor.close().await > 0 {
                info!("Received HUP, dropping YubiKey transaction...");
            }
        }
    });
}

/// Run the agent daemon. Blocks forever (until a fatal accept error).
pub async fn run_agent(
    socket_path: &Path,
    serial_filter: Option<u32>,
    slots: Vec<SlotId>,
    slot_labels: Vec<(SlotId, String)>,
    pinentry_program: Option<PathBuf>,
) -> Result<()> {
    if std::io::stdin().is_terminal() {
        info!("Warning: yubikey-agent-rs is meant to run as a background daemon.");
        info!("Running multiple instances is likely to lead to conflicts.");
        info!("Consider using the launchd or systemd services.");
    }

    let (session, _actor) = build_session(serial_filter, slots, slot_labels, pinentry_program);
    #[cfg(unix)]
    spawn_sighup_handler(_actor);
    serve(socket_path, session).await
}

/// Bind the listener for `socket_path` and serve `session` on it.
/// Split from `run_agent` so tests can serve a mock session.
pub async fn serve(socket_path: &Path, session: AgentSession) -> Result<()> {
    #[cfg(unix)]
    {
        // Remove any stale socket unconditionally, then create the parent dir.
        match std::fs::remove_file(socket_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).context("Failed to remove stale UNIX socket"),
        }
        if let Some(parent) = socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).context("Failed to create UNIX socket folder")?;
        }
        let listener = tokio::net::UnixListener::bind(socket_path)
            .context("Failed to listen on UNIX socket")?;
        ssh_agent_lib::agent::listen(listener, session).await?;
    }
    #[cfg(windows)]
    {
        let listener = ssh_agent_lib::agent::NamedPipeListener::bind(socket_path.as_os_str())
            .context("Failed to listen on named pipe")?;
        ssh_agent_lib::agent::listen(listener, session).await?;
    }
    Ok(())
}
