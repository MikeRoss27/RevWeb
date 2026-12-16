use super::*;

#[tokio::test]
async fn cancel_when_signal_resolves() {
    let cancel = tokio_util::sync::CancellationToken::new();
    cancel_when(async { Ok(()) }, &cancel).await;
    assert!(cancel.is_cancelled());
}

#[tokio::test]
async fn failed_signal_does_not_cancel() {
    let cancel = tokio_util::sync::CancellationToken::new();
    cancel_when(async { Err(std::io::Error::other("no signal")) }, &cancel).await;
    assert!(!cancel.is_cancelled());
}

#[test]
fn outcome_precedence_is_interrupted_then_incomplete_then_findings() {
    let mission = Mission::new(
        "t",
        Scope::new(vec!["x.test".into()], vec![]),
        vec!["https://x.test/".into()],
    );
    let report = webrev_report::SessionReport::build(mission, Vec::new(), Vec::new());
    assert!(scan_outcome(&report, None, None, false).is_ok());
    let err = scan_outcome(&report, None, Some("fetch failed".into()), false).unwrap_err();
    assert!(err.downcast_ref::<IncompleteScan>().is_some());
    let err = scan_outcome(&report, None, Some("fetch failed".into()), true).unwrap_err();
    assert!(err.downcast_ref::<Interrupted>().is_some());
}
