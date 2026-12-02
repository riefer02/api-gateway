//! The durable agent runtime.
//!
//! The gateway admits and grants; this service executes and proves. It owns the
//! job state machine, the worker, connectors, approvals, and execution
//! evidence. It never shares the gateway's database, admin scopes, or process.
//!
//! The boundary is specified in `docs/adr/0008-agent-runtime-boundary.md` and
//! the wire contract in `schemas/job-api.v1.yaml`.

pub mod api;
pub mod auth;
pub mod config;
pub mod connector;
pub mod contract;
pub mod credentials;
pub mod dashboard;
pub mod domain;
pub mod engine;
pub mod evidence;
pub mod metric_names;
pub mod observability;
pub mod store;
pub mod worker;
