//! Commands to agents, as Temporal workflows: one per command, named after its remediation, so
//! that two commands for one service never run at once, and a command the control plane was
//! carrying out when it stopped is finished and recorded once one starts again.

pub mod remediator;
pub mod workflow;

pub const TASK_QUEUE: &str = "sentinella-migration";
