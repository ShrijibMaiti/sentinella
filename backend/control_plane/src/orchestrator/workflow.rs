//! One command to one agent. The workflow asks the agent, then records what it answered: the
//! remediation's state and policy in Postgres, an entry on the ledger, and an event on the
//! console's stream. If the control plane stops in between, the next one to start finishes it.

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{SubsecRound, Utc};
use gateway::sse::MigrationPublisher;
use sentinella_proto::v1::{self, RemediationCmd, RemediationResult, ServiceKey};
use sentinella_types::event::MigrationEvent;
use sentinella_types::remediation::{RemediationClass, State};
use sentinella_types::service::Proto;
use serde::{Deserialize, Serialize};
use temporalio_common::error::ApplicationFailure;
use temporalio_common::RetryPolicy;
use temporalio_macros::{activities, workflow, workflow_methods};
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::{ActivityOptions, WorkflowContext, WorkflowResult};
use tonic::{Code, Status};
use uuid::Uuid;

use crate::agents::Agents;
use crate::ledger::service::LedgerService;
use crate::store::PgStore;

/// Above the agent's own 90 seconds for a command, which staging can take.
const COMMAND: Duration = Duration::from_secs(100);

/// A command, with everything the agent needs, decided before the workflow starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Order {
    /// Also the ledger entry's ID, so that recording it twice records it once.
    pub id: Uuid,
    pub remediation_id: Uuid,
    pub service_id: Uuid,
    pub host_id: Uuid,
    pub port: u16,
    pub proto: Proto,
    pub class: RemediationClass,
    pub from: State,
    pub to: State,
    /// The setting before the command.
    pub was_non_downgradable: bool,
    /// The setting the command asks for.
    pub non_downgradable: bool,
    /// The operator, from their verified access token.
    pub actor: String,
}

/// What the agent answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    pub success: bool,
    /// Where the agent left the service.
    pub state: State,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    /// The agent answered, and its answer is recorded.
    Answered(Answer),
    /// Refused before anything on the host changed, such as a service out of scope.
    Refused(String),
    /// No agent answered in three tries.
    Unreachable(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub order: Order,
    pub answer: Answer,
}

#[workflow]
#[derive(Default)]
pub struct MigrationWorkflow {}

#[workflow_methods]
impl MigrationWorkflow {
    #[run]
    pub async fn run(ctx: &mut WorkflowContext<Self>, order: Order) -> WorkflowResult<Outcome> {
        // Commands are safe to repeat, and an agent may be back after a moment.
        let tries = RetryPolicy::builder().maximum_attempts(3).build();
        let ask = ActivityOptions::with_start_to_close_timeout(COMMAND)
            .retry_policy(tries)
            .build();
        let answer = match ctx
            .execute_activity(MigrationActivities::execute, order.clone(), ask)
            .await
        {
            Ok(Outcome::Answered(answer)) => answer,
            Ok(outcome) => return Ok(outcome),
            Err(error) => return Ok(Outcome::Unreachable(error.to_string())),
        };
        // The agent has acted, so this is retried until it is recorded.
        let record = ActivityOptions::start_to_close_timeout(Duration::from_secs(30));
        let entry = Entry {
            order,
            answer: answer.clone(),
        };
        ctx.execute_activity(MigrationActivities::record, entry, record)
            .await?;
        Ok(Outcome::Answered(answer))
    }
}

/// Gives commands to agents: [`Agents`] in the control plane, something else in tests.
#[async_trait]
pub trait Commander: Send + Sync {
    async fn execute(
        &self,
        actor: &str,
        command: RemediationCmd,
    ) -> Result<RemediationResult, Status>;
}

#[async_trait]
impl Commander for Agents {
    async fn execute(
        &self,
        actor: &str,
        command: RemediationCmd,
    ) -> Result<RemediationResult, Status> {
        Agents::execute(self, actor, command).await
    }
}

pub struct MigrationActivities {
    pub agents: Arc<dyn Commander>,
    pub ledger: Arc<LedgerService>,
    pub store: Arc<PgStore>,
    pub events: MigrationPublisher,
}

fn retry(error: impl Into<Box<dyn Error + Send + Sync>>) -> ActivityError {
    ActivityError::Application(Box::new(ApplicationFailure::builder(error.into()).build()))
}

#[activities]
impl MigrationActivities {
    #[activity]
    pub async fn execute(
        self: Arc<Self>,
        _ctx: ActivityContext,
        order: Order,
    ) -> Result<Outcome, ActivityError> {
        let command = RemediationCmd {
            remediation_id: order.remediation_id.to_string(),
            service: Some(ServiceKey {
                host_id: order.host_id.to_string(),
                port: order.port.into(),
                proto: v1::Proto::from(order.proto).into(),
            }),
            class: v1::RemediationClass::from(order.class).into(),
            from: v1::State::from(order.from).into(),
            to: v1::State::from(order.to).into(),
            non_downgradable: order.non_downgradable,
        };
        match self.agents.execute(&order.actor, command).await {
            Ok(result) => {
                let state = State::try_from(result.state()).map_err(retry)?;
                Ok(Outcome::Answered(Answer {
                    success: result.success,
                    state,
                    detail: result.detail,
                }))
            }
            Err(status) if matches!(status.code(), Code::Unavailable | Code::DeadlineExceeded) => {
                Err(retry(status.message().to_owned()))
            }
            Err(status) => Ok(Outcome::Refused(status.message().to_owned())),
        }
    }

    #[activity]
    pub async fn record(
        self: Arc<Self>,
        _ctx: ActivityContext,
        entry: Entry,
    ) -> Result<(), ActivityError> {
        let Entry { order, answer } = entry;
        let non_downgradable = match answer.success {
            true => order.non_downgradable,
            false => order.was_non_downgradable,
        };
        let event = MigrationEvent {
            remediation_id: order.remediation_id,
            service_id: order.service_id,
            from: order.from,
            to: answer.state,
            non_downgradable,
            actor: order.actor,
            success: answer.success,
            // Postgres keeps microseconds.
            at: Utc::now().trunc_subsecs(6),
        };
        let policy_changed = non_downgradable != order.was_non_downgradable;
        self.store
            .record_command(&event, policy_changed)
            .await
            .map_err(retry)?;
        self.ledger.append(order.id, &event).await.map_err(retry)?;
        // No one may be listening.
        let _ = self.events.send(event);
        Ok(())
    }
}
