//! Starts one `MigrationWorkflow` run by hand and prints its result.
//! Proof-of-plumbing step; the orchestrator normally starts workflows itself.

use temporalio_client::{
    envconfig::LoadClientConfigProfileOptions, Client, ClientOptions, Connection,
    WorkflowGetResultOptions, WorkflowStartOptions,
};

use sentinella_control_plane::orchestrator::workflow::MigrationWorkflow;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (conn_opts, client_opts) =
        ClientOptions::load_from_config(LoadClientConfigProfileOptions::default())?;
    let connection = Connection::connect(conn_opts).await?;
    let client = Client::new(connection, client_opts)?;

    let handle = client
        .start_workflow(
            MigrationWorkflow::run,
            "edge-01.internal.sentinella.test:443".to_string(),
            WorkflowStartOptions::new("sentinella-migration", "manual-test-workflow-id").build(),
        )
        .await?;

    println!("Started workflow, run_id: {:?}", handle.run_id());

    let result = handle
        .get_result(WorkflowGetResultOptions::default())
        .await?;
    println!("Workflow result: {result}");

    Ok(())
}
