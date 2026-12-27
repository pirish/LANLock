pub mod canary;
pub mod linux;

use lanlock_proto::messages::{
    HardwareSignals, LocalLanSignals, SignedCanaryObservation, TpmQuotePayload,
};

pub trait TpmProvider: Send + Sync {
    fn quote_nonce(&self, server_nonce: &[u8; 32]) -> Option<TpmQuotePayload>;
}

pub trait HardwareCollector: Send + Sync {
    fn collect_hardware(
        &self,
        enrolled_interface: &str,
        expected_volume_uuids: &[String],
        server_nonce: &[u8; 32],
    ) -> HardwareSignals;
}

pub trait LanCollector: Send + Sync {
    fn collect_local_lan(&self, enrolled_interface: &str) -> LocalLanSignals;
}

pub trait CanaryCollector: Send + Sync {
    fn collect_canaries(&self) -> Vec<SignedCanaryObservation>;
}

// ---------- Deterministic Mock Collectors for Unit & Integration Tests ----------

#[derive(Clone, Default)]
pub struct MockHardwareCollector {
    pub signals: HardwareSignals,
}

impl HardwareCollector for MockHardwareCollector {
    fn collect_hardware(
        &self,
        _enrolled_interface: &str,
        _expected_volume_uuids: &[String],
        _server_nonce: &[u8; 32],
    ) -> HardwareSignals {
        self.signals.clone()
    }
}

#[derive(Clone, Default)]
pub struct MockLanCollector {
    pub signals: LocalLanSignals,
}

impl LanCollector for MockLanCollector {
    fn collect_local_lan(&self, _enrolled_interface: &str) -> LocalLanSignals {
        self.signals.clone()
    }
}

#[derive(Clone, Default)]
pub struct MockCanaryCollector {
    pub observations: Vec<SignedCanaryObservation>,
}

impl CanaryCollector for MockCanaryCollector {
    fn collect_canaries(&self) -> Vec<SignedCanaryObservation> {
        self.observations.clone()
    }
}
