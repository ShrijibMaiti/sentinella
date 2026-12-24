//! Temporal workflow encoding the migration lifecycle
//! (Discovered -> Staged -> Hybrid -> PqcPreferred -> ClassicalDeprecated).
//!
//! Starts as a hello-world proof that the worker/client plumbing works end to end
//! against a local `temporal server start-dev`, before the real state machine lands.

use std::time::Duration;

use temporalio_macros::{activities, workflow, workflow_methods};
use temporalio_sdk::{
    activities::{ActivityContext, ActivityError},
    ActivityOptions, WorkflowContext, WorkflowResult,
};

#[workflow]
#[derive(Default)]
pub struct MigrationWorkflow;

#[workflow_methods]
impl MigrationWorkflow {
    #[run]
    pub async fn run(
        ctx: &mut WorkflowContext<Self>,
        service_fqdn: String,
    ) -> WorkflowResult<String> {
        let result = ctx
            .execute_activity(
                MigrationActivities::ping,
                service_fqdn,
                ActivityOptions::start_to_close_timeout(Duration::from_secs(10)),
            )
            .await?;
        Ok(result)
    }
}

pub struct MigrationActivities;

#[activities]
impl MigrationActivities {
    #[activity]
    pub async fn ping(
        _ctx: ActivityContext,
        service_fqdn: String,
    ) -> Result<String, ActivityError> {
        Ok(format!(
            "orchestrator can reach activities for {service_fqdn}"
        ))
    }
}
