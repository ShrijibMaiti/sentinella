//! The gateway's [`Remediator`], carried out by [`MigrationWorkflow`].

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use gateway::remediator::{Remediator, RemediatorError};
use sentinella_types::remediation::{Policy, Remediation, RemediationClass, State};
use temporalio_client::errors::WorkflowStartError;
use temporalio_client::{Client, WorkflowGetResultOptions, WorkflowStartOptions};
use uuid::Uuid;

use super::workflow::{Answer, MigrationWorkflow, Order, Outcome};
use super::TASK_QUEUE;
use crate::store::{PgStore, Target};

/// How long a request waits for the agent. The command goes on after that, and shows on the
/// console's stream when it is done.
const WAIT: Duration = Duration::from_secs(300);

pub struct TemporalRemediator {
    client: Client,
    store: Arc<PgStore>,
}

fn unavailable(error: impl ToString) -> RemediatorError {
    RemediatorError::Unavailable(error.to_string())
}

fn invalid(why: String) -> RemediatorError {
    RemediatorError::InvalidTransition(why)
}

/// The next state forward, if there is one.
pub fn next(state: State) -> Option<State> {
    use State::*;
    match state {
        Discovered => Some(Staged),
        Staged => Some(Hybrid),
        Hybrid => Some(PqcPreferred),
        PqcPreferred => Some(ClassicalDeprecated),
        ClassicalDeprecated => None,
    }
}

impl TemporalRemediator {
    pub fn new(client: Client, store: Arc<PgStore>) -> Self {
        Self { client, store }
    }

    async fn target(&self, remediation_id: Uuid) -> Result<Target, RemediatorError> {
        let target = self
            .store
            .target(remediation_id)
            .await
            .map_err(unavailable)?;
        let target = target.ok_or(RemediatorError::NotFound)?;
        match target.remediation.class {
            RemediationClass::Plan => Err(invalid(
                "a planned remediation is carried out by people, not agents".into(),
            )),
            _ => Ok(target),
        }
    }

    /// Runs one command for the remediation, and answers once the agent has.
    async fn order(
        &self,
        target: &Target,
        to: State,
        non_downgradable: bool,
        actor: &str,
    ) -> Result<Answer, RemediatorError> {
        let remediation = &target.remediation;
        let order = Order {
            id: Uuid::new_v4(),
            remediation_id: remediation.id,
            service_id: remediation.service_id,
            host_id: target.host_id,
            port: target.port,
            proto: target.proto,
            class: remediation.class,
            from: remediation.state,
            to,
            was_non_downgradable: target.non_downgradable,
            non_downgradable,
            actor: actor.to_owned(),
        };
        // Named after the remediation, so a second command waits for the first to finish.
        let id = format!("remediation-{}", remediation.id);
        let options = WorkflowStartOptions::new(TASK_QUEUE, id).build();
        let started = self
            .client
            .start_workflow(MigrationWorkflow::run, order, options)
            .await;
        let workflow = started.map_err(|error| match error {
            WorkflowStartError::AlreadyStarted { .. } => RemediatorError::Busy,
            error => unavailable(error),
        })?;
        let result = workflow.get_result(WorkflowGetResultOptions::default());
        let outcome = tokio::time::timeout(WAIT, result).await.map_err(|_| {
            unavailable("the agent has not answered yet; the console will show it when it does")
        })?;
        match outcome.map_err(unavailable)? {
            Outcome::Answered(answer) if answer.success => Ok(answer),
            Outcome::Answered(answer) => Err(RemediatorError::Execution(answer.detail)),
            Outcome::Refused(why) => Err(RemediatorError::Execution(why)),
            Outcome::Unreachable(why) => Err(unavailable(why)),
        }
    }

    async fn moved(
        &self,
        target: Target,
        to: State,
        actor: &str,
    ) -> Result<Remediation, RemediatorError> {
        let answer = self
            .order(&target, to, target.non_downgradable, actor)
            .await?;
        Ok(Remediation {
            state: answer.state,
            updated_at: Utc::now(),
            ..target.remediation
        })
    }
}

#[async_trait]
impl Remediator for TemporalRemediator {
    async fn stage(&self, id: Uuid, actor: &str) -> Result<Remediation, RemediatorError> {
        let target = self.target(id).await?;
        match target.remediation.state {
            State::Discovered => self.moved(target, State::Staged, actor).await,
            state => Err(invalid(format!("it is {state} already"))),
        }
    }

    async fn promote(&self, id: Uuid, actor: &str) -> Result<Remediation, RemediatorError> {
        let target = self.target(id).await?;
        match target.remediation.state {
            State::Discovered => Err(invalid("stage it first".into())),
            state => match next(state) {
                Some(to) => self.moved(target, to, actor).await,
                None => Err(invalid(format!("{state} is the last state"))),
            },
        }
    }

    async fn rollback(
        &self,
        id: Uuid,
        to: State,
        actor: &str,
    ) -> Result<Remediation, RemediatorError> {
        let target = self.target(id).await?;
        let state = target.remediation.state;
        if to >= state {
            return Err(invalid(format!("{to} is not earlier than {state}")));
        }
        if target.non_downgradable {
            return Err(RemediatorError::NonDowngradable);
        }
        self.moved(target, to, actor).await
    }

    async fn set_non_downgradable(
        &self,
        service_id: Uuid,
        non_downgradable: bool,
        actor: &str,
    ) -> Result<Policy, RemediatorError> {
        let open = self.store.current_remediation(service_id).await;
        let id = open
            .map_err(unavailable)?
            .ok_or(RemediatorError::NotFound)?;
        let target = self.target(id).await?;
        let state = target.remediation.state;
        if state < State::Hybrid {
            return Err(invalid(format!(
                "it is {state}: refusing classical clients is offered once it serves hybrid"
            )));
        }
        self.order(&target, state, non_downgradable, actor).await?;
        Ok(Policy {
            service_id,
            non_downgradable,
            set_by: actor.to_owned(),
            set_at: Utc::now(),
        })
    }
}
