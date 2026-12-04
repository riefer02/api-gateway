//! Evidence emission.
//!
//! `EvidenceSink` is the port; the worker depends on it, not on tracing. The
//! stdout adapter is the production implementation, and `RecordingSink` lets
//! the worker tests assert exactly what was emitted.

#[cfg(test)]
use std::sync::Mutex;

use crate::{
    contract::JobEvidence,
    domain::{ApprovalRecord, Job},
    metric_names,
};

pub trait EvidenceSink: Send + Sync {
    fn emit(&self, event: &JobEvidence);
}

/// Call after a new approval request commits. Each action gets its own event.
pub(crate) fn emit_approval_requested(
    sink: &dyn EvidenceSink,
    environment: &str,
    job: &Job,
    record: &ApprovalRecord,
) {
    for item in &record.items {
        sink.emit(&JobEvidence::for_approval(
            "runtime.job.approval_requested",
            environment,
            job,
            "requested",
            job.actor.clone(),
            record.request.id,
            &item.action,
            0,
        ));
    }
    metrics::counter!(metric_names::APPROVALS_REQUESTED_TOTAL).increment(record.items.len() as u64);
}

/// One raw JSON line per event on stdout. Identifiers only.
///
/// The envelope is not a tracing field: a collector must be able to parse the
/// line as-is, and log-level filtering must not be able to silence compliance
/// output. The stdout lock keeps concurrent workers from interleaving lines.
pub struct StdoutEvidenceSink;

impl EvidenceSink for StdoutEvidenceSink {
    fn emit(&self, event: &JobEvidence) {
        use std::io::Write as _;

        let line = match serde_json::to_string(event) {
            Ok(line) => line,
            Err(error) => {
                metrics::counter!(crate::metric_names::EVIDENCE_EMIT_FAILURES_TOTAL).increment(1);
                tracing::warn!(%error, "could not serialize evidence");
                return;
            }
        };

        let stdout = std::io::stdout();
        let mut output = stdout.lock();

        if writeln!(output, "{line}").is_err() {
            metrics::counter!(crate::metric_names::EVIDENCE_EMIT_FAILURES_TOTAL).increment(1);
            tracing::warn!("could not write evidence to stdout");
            return;
        }

        metrics::counter!(crate::metric_names::EVIDENCE_EMITTED_TOTAL).increment(1);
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
