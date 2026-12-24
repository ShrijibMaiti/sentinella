//! 🔁 The migration lifecycle workflow: one per service's open remediation.
//! Operators "poke" it with signals (advance / rollback); the main loop does the
//! real work (talk to the agent, update Postgres) and sleeps between pokes.

use std::time::Duration;
use temporalio_macros::{activities, workflow, workflow_methods};
use temporalio_sdk::{
    activities::{ActivityContext, ActivityError},
    ActivityOptions, SyncWorkflowContext, WorkflowContext, WorkflowResult,
};

use sentinella_types::remediation::State;
use serde::{Deserialize, Serialize};

/// 📝 A note left by a signal, waiting for the main loop to notice it. Bundled into one
/// struct because a signal can only carry a single payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvanceRequest {
    pub actor: String,
    pub to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackRequest {
    pub actor: String,
}

#[derive(Debug, Clone)]
enum Request {
    Advance { actor: String, to: State },
    Rollback { actor: String },
}

#[workflow]
#[derive(Default)]
pub struct MigrationWorkflow {
    current: Option<State>,
    pending: Option<Request>,
}

#[workflow_methods]
impl MigrationWorkflow {
    /// 🏁 Starts already knowing the service's current state (read from Postgres
    /// by whoever starts this workflow).
    #[run]
    pub async fn run(
        ctx: &mut WorkflowContext<Self>,
        starting_state: String,
    ) -> WorkflowResult<String> {
        let starting_state: State = starting_state
            .parse()
            .expect("the orchestrator always passes a real State's wire name");
        ctx.state_mut(|s| s.current = Some(starting_state));

        loop {
            // 😴 Sleep until a signal leaves a note.
            ctx.wait_condition(|s| s.pending.is_some()).await?;
            let request = ctx.state(|s| s.pending.clone()).expect("just checked Some");

            match request {
                Request::Advance { actor, to } => {
                    ctx.execute_activity(
                        MigrationActivities::ping,
                        format!("{actor} advancing to {to:?}"),
                        ActivityOptions::start_to_close_timeout(Duration::from_secs(90)),
                    )
                    .await?;
                    ctx.state_mut(|s| {
                        s.current = Some(to);
                        s.pending = None;
                    });
                }
                Request::Rollback { actor } => {
                    ctx.execute_activity(
                        MigrationActivities::ping,
                        format!("{actor} rolling back"),
                        ActivityOptions::start_to_close_timeout(Duration::from_secs(90)),
                    )
                    .await?;
                    ctx.state_mut(|s| s.pending = None);
                }
            }

            // 🏁 Done for good once the service reaches the final state (Option B).
            if ctx.state(|s| s.current) == Some(State::ClassicalDeprecated) {
                break;
            }
        }

        Ok(ctx.state(|s| format!("{:?}", s.current)))
    }

    /// 📨 "Please move this service forward."
    #[signal]
    pub fn advance(&mut self, _ctx: &mut SyncWorkflowContext<Self>, request: AdvanceRequest) {
        if let Ok(to) = request.to.parse() {
            self.pending = Some(Request::Advance {
                actor: request.actor,
                to,
            });
        }
    }

    /// 📨 "Please undo the current step."
    #[signal]
    pub fn rollback(&mut self, _ctx: &mut SyncWorkflowContext<Self>, request: RollbackRequest) {
        self.pending = Some(Request::Rollback {
            actor: request.actor,
        });
    }
}

pub struct MigrationActivities;

#[activities]
impl MigrationActivities {
    /// 🚧 Placeholder activity — Day 6 replaces this with the real agent call +
    /// Postgres write.
    #[activity]
    pub async fn ping(_ctx: ActivityContext, note: String) -> Result<String, ActivityError> {
        Ok(note)
    }
}
