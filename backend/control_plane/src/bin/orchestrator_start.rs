//! Starts one MigrationWorkflow, sends it an `advance` signal, and prints the result.
//! Proof-of-plumbing step; the real orchestrator will do this from the API, not a CLI.

use temporalio_client::{
    envconfig::LoadClientConfigProfileOptions, Client, ClientOptions, Connection,
    WorkflowGetResultOptions, WorkflowStartOptions,
};

use sentinella_control_plane::orchestrator::workflow::{AdvanceRequest, MigrationWorkflow};

/// A fresh workflow ID each run, so re-running this test doesn't just hand back an
/// already-completed workflow's old result under the same ID.
fn fresh_workflow_id() -> String {
    format!("manual-test-workflow-{}", uuid::Uuid::new_v4())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (conn_opts, client_opts) =
        ClientOptions::load_from_config(LoadClientConfigProfileOptions::default())?;
    let connection = Connection::connect(conn_opts).await?;
    let client = Client::new(connection, client_opts)?;

    let handle = client
        .start_workflow(
            MigrationWorkflow::run,
            "discovered".to_string(),
            WorkflowStartOptions::new("sentinella-migration", fresh_workflow_id()).build(),
        )
        .await?;

    println!("Started workflow, run_id: {:?}", handle.run_id());

    // 📨 Poke it forward: discovered -> staged.
    handle
        .signal(
            MigrationWorkflow::advance,
            AdvanceRequest {
                actor: "cli:manual-test".to_string(),
                to: "staged".to_string(),
            },
            Default::default(),
        )
        .await?;
    println!("Sent advance signal: discovered -> staged");

    // 📨 Poke it again: staged -> classical_deprecated, so the workflow actually finishes
    // (we picked "Option B": it only keeps running until the final state).
    handle
        .signal(
            MigrationWorkflow::advance,
            AdvanceRequest {
                actor: "cli:manual-test".to_string(),
                to: "classical_deprecated".to_string(),
            },
            Default::default(),
        )
        .await?;
    println!("Sent advance signal: staged -> classical_deprecated");

    let result = handle
        .get_result(WorkflowGetResultOptions::default())
        .await?;
    println!("Workflow result: {result}");

    Ok(())
}
