//! Hosts the migration-lifecycle workflow and its activities, polling Temporal's
//! "sentinella-migration" task queue. Proof-of-plumbing step: runs the hello-world-shaped
//! `MigrationWorkflow` against a local `temporal server start-dev`, before the real
//! Staged->Hybrid->PqcPreferred->ClassicalDeprecated state machine lands.

use temporalio_client::{
    envconfig::LoadClientConfigProfileOptions, Client, ClientOptions, Connection,
};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};

use sentinella_control_plane::orchestrator::workflow::{MigrationActivities, MigrationWorkflow};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = Runtime::from_current_tokio(Default::default())?;
    let (conn_opts, client_opts) =
        ClientOptions::load_from_config(LoadClientConfigProfileOptions::default())?;
    let connection = Connection::connect(conn_opts).await?;
    let client = Client::new(connection, client_opts)?;

    let worker_options = WorkerOptions::new("sentinella-migration")
        .register_workflow::<MigrationWorkflow>()?
        .register_activities(MigrationActivities)
        .build();

    let mut worker = Worker::new(&runtime, client, worker_options)?;
    println!("Worker started on task queue: sentinella-migration");
    worker.run().await?;

    Ok(())
}
