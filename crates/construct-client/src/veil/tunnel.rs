//! The tunnel: construct-veil's coordinator in this process, one session at a time, its local
//! port where [`crate::grpc::route`] sends the connections.

use std::sync::{
    Arc,
    atomic::{AtomicU16, Ordering},
};
use tokio::sync::Mutex;

use construct_veil::veil::{
    DialOutcome, MethodSet, VeilConfig, VeilCoordinator, VeilFrontAuthV3, VeilFrontObfuscator,
};
use zeroize::Zeroizing;

use super::trust::Front;

pub type SessionDial = Arc<dyn Fn(&str, u16, DialOutcome) + Send + Sync>;

pub struct Tunnel {
    coordinator: Mutex<Option<VeilCoordinator>>,
}

impl Default for Tunnel {
    fn default() -> Self {
        Self::new()
    }
}

impl Tunnel {
    /// A coordinator with veil-front.
    pub fn new() -> Self {
        super::install_chrome_hello();
        Self {
            coordinator: Mutex::default(),
        }
    }

    /// Open a session to `front`, ending the one before; the local port gRPC goes to.
    /// `veil_sk` signs the TLS exporter for a key-bound capability (AUTH v3). `on_dial` hears what
    /// each dial of this session comes to, the first one included.
    pub async fn start(
        &self,
        front: &Front,
        veil_sk: &[u8; 32],
        on_dial: SessionDial,
    ) -> Result<u16, String> {
        let mut active = self.coordinator.lock().await;
        if let Some(old) = active.take() {
            old.stop().await;
        }
        let mut coordinator = VeilCoordinator::new(VeilConfig::default());
        coordinator.register(Box::new(VeilFrontObfuscator::new()));
        // The probe runs before the listener is bound. Later dials always carry
        // this session's listener, even if a different session now uses the same relay.
        let listener = Arc::new(AtomicU16::new(0));
        let port = listener.clone();
        coordinator.observe_dials(Arc::new(move |relay, outcome| {
            on_dial(relay, port.load(Ordering::Acquire), outcome);
        }));
        let (ticket, auth_v3) = match front.version {
            2 => (
                String::new(),
                VeilFrontAuthV3 {
                    capability_v2_b64: front.capability.clone(),
                    veil_sk_hex: Zeroizing::new(hex::encode(veil_sk)).to_string(),
                },
            ),
            _ => (front.capability.clone(), VeilFrontAuthV3::default()),
        };
        let started = coordinator
            .start_session_with_params(
                front.relay.clone(),
                MethodSet::all(),
                front.sni.clone(),
                front.spki.clone(),
                ticket,
                auth_v3,
            )
            .await
            .map_err(|e| e.to_string())?;
        listener.store(started.port, Ordering::Release);
        *active = Some(coordinator);
        Ok(started.port)
    }

    pub async fn stop(&self) {
        if let Some(active) = self.coordinator.lock().await.take() {
            active.stop().await;
        }
    }
}
