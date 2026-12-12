//! The elastalert3 engine: the daemon (`src/main.rs`) and the REST API (`api/`) are built on it.

pub mod alert;
pub mod alerters;
pub mod config;
pub mod correlation;
pub mod discover;
pub mod engine;
pub mod enhancements;
pub mod es;
pub mod exceptions;
pub mod field;
pub mod hours;
pub mod index;
pub mod lint;
pub mod llm;
pub mod logger;
pub mod metrics;
pub mod mitre;
pub mod notify;
pub mod querylang;
pub mod rule;
pub mod rule_types;
pub mod setup;
pub mod sigma;
pub mod testrule;
pub mod time;
pub mod types;
pub mod writeback;

// The memory accounting of `metrics` needs its allocator; the daemon installs it in `main.rs`.
#[cfg(test)]
#[global_allocator]
static GLOBAL: metrics::Tracking = metrics::Tracking;
