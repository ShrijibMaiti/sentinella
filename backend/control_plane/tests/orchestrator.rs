//! Commands through Temporal, against a Temporal dev server (downloaded on first run), Postgres,
//! and an agent that answers as the test tells it to.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use gateway::ledger_store::LedgerStore;
use gateway::remediator::{Remediator, RemediatorError};
use sentinella_control_plane::ledger::service::LedgerService;
use sentinella_control_plane::orchestrator::remediator::TemporalRemediator;
use sentinella_control_plane::orchestrator::workflow::{
    Commander, MigrationActivities, MigrationWorkflow,
};
use sentinella_control_plane::orchestrator::TASK_QUEUE;
use sentinella_control_plane::store::PgStore;
use sentinella_crypto::signing::SigningKey;
use sentinella_proto::v1::{self, RemediationCmd, RemediationResult};
use sentinella_types::event::MigrationEvent;
use sentinella_types::remediation::State::{self, *};
use sqlx::PgPool;
use temporalio_client::Client;
use temporalio_sdk::testing::{LocalWorkflowEnvironmentOptions, WorkflowEnvironment};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::sync::{broadcast, Notify};
use tonic::Status;
use uuid::Uuid;

const HOST: Uuid = Uuid::from_u128(1);
const SERVICE: Uuid = Uuid::from_u128(2);
const REMEDIATION: Uuid = Uuid::from_u128(3);

/// Answers each command with the next scripted answer, or by doing what it was told.
#[derive(Default)]
struct Agent {
    heard: Mutex<Vec<RemediationCmd>>,
    answers: Mutex<VecDeque<Result<RemediationResult, Status>>>,
    /// Holds the next command until notified.
    hold: Mutex<Option<Arc<Notify>>>,
    /// Closed once the agent has the command, as if the control plane lost its database.
    close: Mutex<Option<PgPool>>,
}

#[async_trait]
impl Commander for Agent {
    async fn execute(
        &self,
        actor: &str,
        command: RemediationCmd,
    ) -> Result<RemediationResult, Status> {
        assert_eq!(actor, "sneha");
        let hold = self.hold.lock().unwrap().take();
        self.heard.lock().unwrap().push(command.clone());
        let close = self.close.lock().unwrap().take();
        if let Some(pool) = close {
            pool.close().await;
        }
        if let Some(hold) = hold {
            hold.notified().await;
        }
        let scripted = self.answers.lock().unwrap().pop_front();
        scripted.unwrap_or(Ok(RemediationResult {
            remediation_id: command.remediation_id.clone(),
            success: true,
            state: command.to,
            detail: String::new(),
        }))
    }
}

impl Agent {
    fn heard(&self) -> Vec<(State, State, bool)> {
        let heard = self.heard.lock().unwrap();
        let state = |s: i32| State::try_from(v1::State::try_from(s).unwrap()).unwrap();
        heard
            .iter()
            .map(|c| (state(c.from), state(c.to), c.non_downgradable))
            .collect()
    }

    fn answer(&self, answer: Result<RemediationResult, Status>) {
        self.answers.lock().unwrap().push_back(answer);
    }
}

async fn state(pool: &PgPool) -> String {
    let query = "SELECT state FROM remediations WHERE id = $1";
    sqlx::query_scalar(query)
        .bind(REMEDIATION)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn entries(ledger: &LedgerService) -> Vec<MigrationEvent> {
    let page = ledger.page(None).unwrap();
    page.items.into_iter().map(|entry| entry.event).collect()
}

async fn seed(pool: &PgPool) {
    sqlx::query("INSERT INTO hosts (id, fqdn, in_scope) VALUES ($1, 'agent.test', true)")
        .bind(HOST)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO services (id, host_id, port, proto, link_type) VALUES ($1, $2, 8443, 'tcp', 'dynamic')",
    )
    .bind(SERVICE)
    .bind(HOST)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO remediations (id, service_id, class) VALUES ($1, $2, 'proxy')")
        .bind(REMEDIATION)
        .bind(SERVICE)
        .execute(pool)
        .await
        .unwrap();
}

/// A control plane's worker, on `pool`: its ledger, and the stream the console would watch.
async fn worker(
    runtime: &Runtime,
    client: &Client,
    agent: Arc<Agent>,
    pool: &PgPool,
) -> (
    Worker,
    Arc<LedgerService>,
    broadcast::Receiver<MigrationEvent>,
) {
    let key = SigningKey::from_seed(&[7; SigningKey::SEED_LEN]).unwrap();
    let ledger = Arc::new(LedgerService::open(pool.clone(), key).await.unwrap());
    let (events, stream) = broadcast::channel(16);
    let activities = MigrationActivities {
        agents: agent,
        ledger: ledger.clone(),
        store: Arc::new(PgStore::new(pool.clone())),
        events,
    };
    let options = WorkerOptions::new(TASK_QUEUE)
        .register_workflow::<MigrationWorkflow>()
        .unwrap()
        .register_activities(activities)
        .build();
    let worker = Worker::new(runtime, client.clone(), options).unwrap();
    (worker, ledger, stream)
}

#[sqlx::test(migrations = "../migrations")]
async fn commands_reach_the_agent_and_are_recorded(pool: PgPool) {
    seed(&pool).await;
    let temporal = WorkflowEnvironment::start_local(LocalWorkflowEnvironmentOptions::default())
        .await
        .expect("a Temporal dev server");
    let client = temporal.client().clone();
    let agent = Arc::new(Agent::default());
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();
    let (mut worker, ledger, mut stream) = worker(&runtime, &client, agent.clone(), &pool).await;
    let stop = worker.shutdown_handle();
    let store = Arc::new(PgStore::new(pool.clone()));
    let remediator = Arc::new(TemporalRemediator::new(client, store));

    let commands = async {
        // Forward, a step at a time, as the operator who asked.
        let staged = remediator.stage(REMEDIATION, "sneha").await.unwrap();
        assert_eq!(staged.state, Staged);
        assert_eq!(state(&pool).await, "staged");
        let event = stream.recv().await.unwrap();
        assert_eq!(
            (event.from, event.to, event.success),
            (Discovered, Staged, true)
        );
        assert_eq!(event.actor, "sneha");
        assert_eq!(
            remediator
                .promote(REMEDIATION, "sneha")
                .await
                .unwrap()
                .state,
            Hybrid
        );

        // Refused here, before any agent hears of it.
        let wrong = remediator
            .rollback(REMEDIATION, PqcPreferred, "sneha")
            .await;
        assert!(
            matches!(wrong, Err(RemediatorError::InvalidTransition(_))),
            "{wrong:?}"
        );
        let again = remediator.stage(REMEDIATION, "sneha").await;
        assert!(
            matches!(again, Err(RemediatorError::InvalidTransition(_))),
            "{again:?}"
        );
        let unknown = remediator.promote(Uuid::from_u128(99), "sneha").await;
        assert!(
            matches!(unknown, Err(RemediatorError::NotFound)),
            "{unknown:?}"
        );

        // Classical clients refused: a command like the others, at the same state.
        let policy = remediator
            .set_non_downgradable(SERVICE, true, "sneha")
            .await
            .unwrap();
        assert_eq!(
            (policy.non_downgradable, policy.set_by.as_str()),
            (true, "sneha")
        );
        let stored: (bool, String) =
            sqlx::query_as("SELECT non_downgradable, set_by FROM policy WHERE service_id = $1")
                .bind(SERVICE)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored, (true, "sneha".to_owned()));
        let back = remediator.rollback(REMEDIATION, Staged, "sneha").await;
        assert!(
            matches!(back, Err(RemediatorError::NonDowngradable)),
            "{back:?}"
        );
        // Every later command carries the setting.
        assert_eq!(
            remediator
                .promote(REMEDIATION, "sneha")
                .await
                .unwrap()
                .state,
            PqcPreferred
        );

        // The agent tried and failed: recorded, and the service is where the agent left it.
        agent.answer(Ok(RemediationResult {
            remediation_id: REMEDIATION.to_string(),
            success: false,
            state: v1::State::PqcPreferred.into(),
            detail: "the service did not answer".into(),
        }));
        let failed = remediator.promote(REMEDIATION, "sneha").await;
        assert!(
            matches!(&failed, Err(RemediatorError::Execution(d)) if d.contains("did not answer")),
            "{failed:?}"
        );
        assert_eq!(state(&pool).await, "pqc_preferred");

        // Refused outright, as a service out of scope is: nothing to record.
        agent.answer(Err(Status::permission_denied("service is not in scope")));
        let refused = remediator.promote(REMEDIATION, "sneha").await;
        assert!(
            matches!(refused, Err(RemediatorError::Execution(_))),
            "{refused:?}"
        );

        // One command at a time per remediation.
        let hold = Arc::new(Notify::new());
        *agent.hold.lock().unwrap() = Some(hold.clone());
        let first = remediator.promote(REMEDIATION, "sneha");
        let second = async {
            while agent.heard.lock().unwrap().len() < 7 {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            let busy = remediator
                .set_non_downgradable(SERVICE, false, "sneha")
                .await;
            hold.notify_one();
            busy
        };
        let (first, second) = tokio::join!(first, second);
        assert_eq!(first.unwrap().state, ClassicalDeprecated);
        assert!(matches!(second, Err(RemediatorError::Busy)), "{second:?}");

        // Classical allowed again, then all the way back in one step.
        let policy = remediator
            .set_non_downgradable(SERVICE, false, "sneha")
            .await
            .unwrap();
        assert!(!policy.non_downgradable);
        let back = remediator
            .rollback(REMEDIATION, Discovered, "sneha")
            .await
            .unwrap();
        assert_eq!(back.state, Discovered);

        assert_eq!(
            agent.heard(),
            [
                (Discovered, Staged, false),
                (Staged, Hybrid, false),
                (Hybrid, Hybrid, true),
                (Hybrid, PqcPreferred, true),
                (PqcPreferred, ClassicalDeprecated, true),
                (PqcPreferred, ClassicalDeprecated, true),
                (PqcPreferred, ClassicalDeprecated, true),
                (ClassicalDeprecated, ClassicalDeprecated, false),
                (ClassicalDeprecated, Discovered, false),
            ]
        );
        let ledger: Vec<_> = entries(&ledger)
            .into_iter()
            .map(|e| (e.from, e.to, e.non_downgradable, e.success, e.actor))
            .collect();
        let sneha = || "sneha".to_owned();
        assert_eq!(
            ledger,
            [
                (Discovered, Staged, false, true, sneha()),
                (Staged, Hybrid, false, true, sneha()),
                (Hybrid, Hybrid, true, true, sneha()),
                (Hybrid, PqcPreferred, true, true, sneha()),
                (PqcPreferred, PqcPreferred, true, false, sneha()),
                (PqcPreferred, ClassicalDeprecated, true, true, sneha()),
                (
                    ClassicalDeprecated,
                    ClassicalDeprecated,
                    false,
                    true,
                    sneha()
                ),
                (ClassicalDeprecated, Discovered, false, true, sneha()),
            ]
        );
        assert_eq!(state(&pool).await, "discovered");
    };

    let working = worker.run();
    tokio::pin!(working);
    tokio::select! {
        () = commands => {}
        result = &mut working => panic!("the worker stopped: {result:?}"),
    }
    stop();
    working.await.unwrap();
    temporal.shutdown().await.unwrap();
}

async fn ledger_entries(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM ledger_entries")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The control plane stops after the agent has answered and before the answer is recorded. The
/// next control plane records it, once, without asking the agent again.
#[sqlx::test(migrations = "../migrations")]
async fn a_restarted_control_plane_finishes_the_command(pool: PgPool) {
    seed(&pool).await;
    let temporal = WorkflowEnvironment::start_local(LocalWorkflowEnvironmentOptions::default())
        .await
        .expect("a Temporal dev server");
    let client = temporal.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();
    let store = Arc::new(PgStore::new(pool.clone()));
    let remediator = TemporalRemediator::new(client.clone(), store);
    let staging = tokio::spawn(async move { remediator.stage(REMEDIATION, "sneha").await });

    // The first control plane loses its database once the agent has the command.
    let lost = PgPool::connect_with((*pool.connect_options()).clone())
        .await
        .unwrap();
    let first = Arc::new(Agent::default());
    *first.close.lock().unwrap() = Some(lost.clone());
    let (mut worker_a, _, _) = worker(&runtime, &client, first.clone(), &lost).await;
    let stop = worker_a.shutdown_handle();
    let running = worker_a.run();
    tokio::pin!(running);
    let answered = async {
        while first.heard.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Recording fails, and Temporal tries again.
        tokio::time::sleep(Duration::from_secs(2)).await;
    };
    tokio::select! {
        () = answered => {}
        result = &mut running => panic!("the first worker stopped: {result:?}"),
    }
    stop();
    running.await.unwrap();
    assert_eq!(state(&pool).await, "discovered");
    assert_eq!(ledger_entries(&pool).await, 0);

    // The next control plane, on its own connections.
    let second = Arc::new(Agent::default());
    let (mut worker_b, ledger, mut stream) = worker(&runtime, &client, second.clone(), &pool).await;
    let stop = worker_b.shutdown_handle();
    let running = worker_b.run();
    tokio::pin!(running);
    let recorded = tokio::time::timeout(Duration::from_secs(60), stream.recv());
    let event = tokio::select! {
        event = recorded => event.expect("recorded within a minute").unwrap(),
        result = &mut running => panic!("the second worker stopped: {result:?}"),
    };
    assert_eq!(
        (event.from, event.to, event.success, event.actor.as_str()),
        (Discovered, Staged, true, "sneha")
    );
    // The console's call, still waiting, hears the answer too.
    let staged = tokio::select! {
        staged = staging => staged.unwrap().unwrap(),
        result = &mut running => panic!("the second worker stopped: {result:?}"),
    };
    assert_eq!(staged.state, Staged);
    stop();
    running.await.unwrap();

    assert_eq!(first.heard(), [(Discovered, Staged, false)]);
    assert!(second.heard().is_empty(), "the agent was asked again");
    assert_eq!(state(&pool).await, "staged");
    assert_eq!(ledger_entries(&pool).await, 1);
    let entries: Vec<_> = entries(&ledger)
        .into_iter()
        .map(|e| (e.from, e.to))
        .collect();
    assert_eq!(entries, [(Discovered, Staged)]);
    temporal.shutdown().await.unwrap();
}
