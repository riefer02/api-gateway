//! The runtime's domain: the job model, its states, and the one transition
//! table.
//!
//! Nothing here does I/O. The store, the HTTP API, and the worker depend on
//! these types; they do not leak into them.

pub mod job;

pub use job::{Actor, Idempotency, Job, JobError, JobState, NewJob, Progress, Transition};
