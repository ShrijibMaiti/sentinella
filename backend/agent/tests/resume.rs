//! Discovery waits until the remediator has put saved migrations back.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::Ca;
use sentinella_agent::remediation::Remediator;
use tokio::sync::watch;

#[tokio::test(flavor = "multi_thread")]
async fn resumed_once_the_first_pass_is_done() {
    let ca = Ca::new();
    let directory = tempfile::tempdir().unwrap();
    let (_scopes, receiver) = watch::channel(None);
    let (_, certificate) = ca.issue_with_der("agent.test");
    let remediator = Arc::new(Remediator::new(
        directory.path().to_owned(),
        certificate,
        receiver,
    ));
    let mut resumed = remediator.resumed();
    assert!(!*resumed.borrow(), "resumed before it ran");

    let running = remediator.clone();
    tokio::spawn(async move { running.run().await.unwrap() });
    tokio::time::timeout(Duration::from_secs(5), resumed.wait_for(|done| *done))
        .await
        .expect("resumed within five seconds")
        .unwrap();
}
