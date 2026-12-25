//! Stopping the agent while the control plane holds its handshake stream open.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{entry, scope_key, sign_hosts, verify, Ca, HOST};
use sentinella_agent::remediation::Remediator;
use sentinella_agent::server;
use sentinella_control_plane::{agents::Agents, authorizer::Authorizer};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_stream::StreamExt;

#[tokio::test(flavor = "multi_thread")]
async fn the_agent_stops_while_the_control_plane_watches() {
    sentinella_crypto::install_pqc_only();
    let ca = Ca::new();
    let directory = tempfile::tempdir().unwrap();
    let mut host = entry(9);
    host.addresses = vec![[127, 0, 0, 1].into()];
    let scope = verify(sign_hosts(&scope_key(), 1, vec![host]));
    let (_scopes, receiver) = watch::channel(Some(scope.clone()));
    let (identity, certificate) = ca.issue_with_der("agent.test");
    let remediator = Arc::new(Remediator::new(
        directory.path().to_owned(),
        certificate,
        receiver,
    ));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (stop, stopped) = watch::channel(false);
    let serving = tokio::spawn(server::serve(
        listener,
        ca.certificate(),
        identity,
        "control-plane.test".to_owned(),
        remediator.clone(),
        stopped,
    ));
    let running = remediator.clone();
    tokio::spawn(async move { running.run().await.unwrap() });

    let agents = Agents::new(
        Arc::new(Authorizer::new(scope)),
        ca.certificate(),
        ca.issue("control-plane.test"),
    )
    .with_port(port);
    let mut watching = Box::pin(agents.handshakes(HOST).await.expect("the stream opens"));
    // The stream is open; nothing has been brokered.
    assert!(
        tokio::time::timeout(Duration::from_millis(300), watching.next())
            .await
            .is_err()
    );

    stop.send(true).unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(10), serving).await;
    drop(watching);
    let served = ended.expect("serving must stop although the control plane still watches");
    served.unwrap().unwrap();
}
