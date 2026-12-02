//! Evidence emission.
//!
//! `EvidenceSink` is the port; the worker depends on it, not on tracing. The
//! tracing adapter is the production implementation, and `RecordingSink` lets
//! the worker tests assert exactly what was emitted.

#[cfg(test)]
use std::sync::Mutex;

use crate::contract::JobEvidence;

pub trait EvidenceSink: Send + Sync {
    fn emit(&self, event: &JobEvidence);
}

/// One JSON line per event on the `runtime.evidence` target. Identifiers only.
pub struct TracingEvidenceSink;

impl EvidenceSink for TracingEvidenceSink {
    fn emit(&self, event: &JobEvidence) {
        match serde_json::to_string(event) {
            Ok(line) => tracing::info!(target: "runtime.evidence", evidence = %line),
            Err(error) => {
                metrics::counter!(crate::metric_names::EVIDENCE_EMIT_FAILURES_TOTAL).increment(1);
                tracing::warn!(%error, "could not serialize evidence");
            }
        }
    }
}

/// Records serialized events for tests. Never compiled into production.
#[cfg(test)]
#[derive(Default)]
pub struct RecordingSink {
    events: Mutex<Vec<serde_json::Value>>,
}

#[cfg(test)]
impl RecordingSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.events
            .lock()
            .expect("events")
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn event_types(&self) -> Vec<String> {
        self.events
            .lock()
            .expect("events")
            .iter()
            .filter_map(|event| {
                event["event_type"]
                    .as_str()
                    .map(str::to_owned)
            })
            .collect()
    }

    pub fn last(&self) -> Option<serde_json::Value> {
        self.events
            .lock()
            .expect("events")
            .last()
            .cloned()
    }

    pub fn outcomes(&self) -> Vec<String> {
        self.events
            .lock()
            .expect("events")
            .iter()
            .filter_map(|event| {
                event["outcome"]
                    .as_str()
                    .map(str::to_owned)
            })
            .collect()
    }
}

#[cfg(test)]
impl EvidenceSink for RecordingSink {
    fn emit(&self, event: &JobEvidence) {
        if let Ok(value) = serde_json::to_value(event) {
            self.events
                .lock()
                .expect("events")
                .push(value);
        }
    }
}
