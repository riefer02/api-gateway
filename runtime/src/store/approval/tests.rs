use super::*;
use serde_json::json;

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

fn action(job_id: Uuid, index: u32, amount: i64) -> ActionIntent {
    ActionIntent::new(
        job_id,
        "reconcile",
        index,
        "invoice.update",
        json!({"invoice": index, "amount": amount}),
        Some(format!("invoice:{index}")),
        vec![RiskClass::ArtifactWrite],
        "policy-1",
        now(),
    )
    .expect("action")
}

fn new_approval(job_id: Uuid, actions: Vec<ActionIntent>) -> NewApproval {
    NewApproval {
        job_id,
        tenant_id: "acme".to_owned(),
        customer_id: Some("customer-1".to_owned()),
        mode: ApprovalMode::Manifest,
        actions,
        requested_by: Actor {
            sub: "user-1".to_owned(),
            iss: None,
        },
        created_at: now(),
        expires_at: now() + time::Duration::hours(1),
    }
}

fn claim() -> Claim {
    Claim {
        worker_id: "worker".to_owned(),
        lease_id: 1,
    }
}

fn approver() -> Actor {
    Actor {
        sub: "approver-1".to_owned(),
        iss: Some("https://issuer.test".to_owned()),
    }
}

#[tokio::test]
async fn export_pages_forward_across_equal_timestamps() {
    let store = InMemoryApprovalStore::new();
    let job = Uuid::new_v4();
    let created_at = now();
    let mut created = Vec::new();
    for amount in 0..3 {
        let mut new = new_approval(job, vec![action(job, 0, 10 + amount)]);
        new.created_at = created_at;
        created.push(store.create(new).await.expect("create"));
    }
    created.sort_by_key(|record| record.request.id);

    let first = store
        .export("acme", None, None, 1)
        .await
        .expect("first page");
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].request.id, created[0].request.id);

    let second = store
        .export(
            "acme",
            Some(first[0].request.created_at),
            Some(first[0].request.id),
            10,
        )
        .await
        .expect("second page");
    let ids: Vec<_> = second
        .iter()
        .map(|record| record.request.id)
        .collect();
    assert_eq!(ids, vec![created[1].request.id, created[2].request.id]);
}

#[tokio::test]
async fn a_request_round_trips_and_appears_in_the_queue() {
    let store = InMemoryApprovalStore::new();
    let job = Uuid::new_v4();
    let created = store
        .create(new_approval(job, vec![action(job, 0, 10)]))
        .await
        .expect("create");

    assert_eq!(created.items.len(), 1);
    assert!(created.decision.is_none());
    assert!(
        created.request.verify_manifest(
            &created
                .items
                .iter()
                .map(|item| item.action.clone())
                .collect::<Vec<_>>()
        )
    );

    let fetched = store
        .get("acme", created.request.id)
        .await
        .expect("get");
    assert_eq!(fetched.request.id, created.request.id);

    let pending = store
        .pending("acme", OffsetDateTime::now_utc(), 10)
        .await
        .expect("pending");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].item_count, 1);

    let for_job = store
        .for_job("acme", job)
        .await
        .expect("for job");
    assert_eq!(for_job.len(), 1);
}

#[tokio::test]
async fn the_requester_cannot_approve_their_own_action() {
    let store = InMemoryApprovalStore::new();
    let job = Uuid::new_v4();
    let created = store
        .create(new_approval(job, vec![action(job, 0, 10)]))
        .await
        .expect("create");

    assert!(matches!(
        store
            .decide(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                Actor {
                    sub: "user-1".to_owned(),
                    iss: None,
                },
                Decision::Allow,
                None,
            )
            .await,
        Err(ApprovalStoreError::SelfApproval)
    ));
}

#[tokio::test]
async fn a_revoked_request_cannot_be_consumed_or_redecided() {
    let store = InMemoryApprovalStore::new();
    let job = Uuid::new_v4();
    let created = store
        .create(new_approval(job, vec![action(job, 0, 10)]))
        .await
        .expect("create");
    store
        .decide(
            "acme",
            created.request.id,
            OffsetDateTime::now_utc(),
            approver(),
            Decision::Allow,
            None,
        )
        .await
        .expect("decide");
    let revoked = store
        .revoke(
            "acme",
            created.request.id,
            OffsetDateTime::now_utc(),
            approver(),
            Some("changed plan".to_owned()),
        )
        .await
        .expect("revoke");
    assert_eq!(revoked.events.len(), 1);
    assert_eq!(revoked.events[0].kind, ApprovalEventKind::Revoked);

    assert!(matches!(
        store
            .consume(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                &created.items[0].action,
                1,
                &claim(),
            )
            .await,
        Err(ApprovalStoreError::Approval(ApprovalError::Revoked))
    ));
    assert!(matches!(
        store
            .revoke(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                approver(),
                None,
            )
            .await,
        Err(ApprovalStoreError::Approval(ApprovalError::AlreadyRevoked))
    ));
}

#[tokio::test]
async fn an_outcome_is_recorded_once_per_consumed_attempt() {
    let store = InMemoryApprovalStore::new();
    let job = Uuid::new_v4();
    let created = store
        .create(new_approval(job, vec![action(job, 0, 10)]))
        .await
        .expect("create");
    let action = created.items[0].action.clone();

    assert!(matches!(
        store
            .record_outcome(
                "acme",
                created.request.id,
                &action,
                1,
                ApprovalEventKind::OutcomeSucceeded,
                None,
                OffsetDateTime::now_utc(),
            )
            .await,
        Err(ApprovalStoreError::Approval(ApprovalError::Invalid(
            "outcome without consumption"
        )))
    ));

    store
        .decide(
            "acme",
            created.request.id,
            OffsetDateTime::now_utc(),
            approver(),
            Decision::Allow,
            None,
        )
        .await
        .expect("decide");
    store
        .consume(
            "acme",
            created.request.id,
            OffsetDateTime::now_utc(),
            &action,
            1,
            &claim(),
        )
        .await
        .expect("consume");
    let first = store
        .record_outcome(
            "acme",
            created.request.id,
            &action,
            1,
            ApprovalEventKind::OutcomeSucceeded,
            None,
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("outcome");
    let second = store
        .record_outcome(
            "acme",
            created.request.id,
            &action,
            1,
            ApprovalEventKind::OutcomeFailed,
            Some("late".to_owned()),
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("idempotent outcome");
    assert_eq!(first.id, second.id);
    assert_eq!(second.kind, ApprovalEventKind::OutcomeSucceeded);
}

#[tokio::test]
async fn a_manifest_item_denial_blocks_only_that_action() {
    let store = InMemoryApprovalStore::new();
    let job = Uuid::new_v4();
    let actions = vec![action(job, 0, 10), action(job, 1, 20)];
    let created = store
        .create(new_approval(job, actions.clone()))
        .await
        .expect("create");
    store
        .decide(
            "acme",
            created.request.id,
            OffsetDateTime::now_utc(),
            approver(),
            Decision::Allow,
            None,
        )
        .await
        .expect("request decision");
    let denied = store
        .decide_item(
            "acme",
            created.request.id,
            &actions[1].id,
            OffsetDateTime::now_utc(),
            approver(),
            Decision::Deny,
            Some("second action is too risky".to_owned()),
        )
        .await
        .expect("item decision");
    assert_eq!(denied.item_decisions.len(), 1);
    assert_eq!(denied.item_decisions[0].decision, Decision::Deny);

    assert!(matches!(
        store
            .consume(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                &actions[1],
                1,
                &claim(),
            )
            .await,
        Err(ApprovalStoreError::Approval(ApprovalError::NotApproved))
    ));
    store
        .consume(
            "acme",
            created.request.id,
            OffsetDateTime::now_utc(),
            &actions[0],
            1,
            &claim(),
        )
        .await
        .expect("first action remains allowed");
}

#[tokio::test]
async fn a_decision_is_append_only_and_single_use() {
    let store = InMemoryApprovalStore::new();
    let job = Uuid::new_v4();
    let created = store
        .create(new_approval(job, vec![action(job, 0, 10)]))
        .await
        .expect("create");

    let decided = store
        .decide(
            "acme",
            created.request.id,
            OffsetDateTime::now_utc(),
            approver(),
            Decision::Allow,
            Some("ok".to_owned()),
        )
        .await
        .expect("decide");
    assert_eq!(
        decided
            .decision
            .as_ref()
            .map(|decision| decision.decision),
        Some(Decision::Allow)
    );

    assert!(matches!(
        store
            .decide(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                approver(),
                Decision::Deny,
                None,
            )
            .await,
        Err(ApprovalStoreError::Approval(ApprovalError::AlreadyDecided))
    ));

    let action = created.items[0].action.clone();
    store
        .consume(
            "acme",
            created.request.id,
            OffsetDateTime::now_utc(),
            &action,
            1,
            &claim(),
        )
        .await
        .expect("first attempt");
    assert!(matches!(
        store
            .consume(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                &action,
                1,
                &claim()
            )
            .await,
        Err(ApprovalStoreError::Approval(ApprovalError::AlreadyConsumed))
    ));

    // A retry is a new attempt, not a second execution of the same one.
    store
        .consume(
            "acme",
            created.request.id,
            OffsetDateTime::now_utc(),
            &action,
            2,
            &claim(),
        )
        .await
        .expect("retry attempt");
}

#[tokio::test]
async fn a_denied_action_cannot_be_consumed() {
    let store = InMemoryApprovalStore::new();
    let job = Uuid::new_v4();
    let created = store
        .create(new_approval(job, vec![action(job, 0, 10)]))
        .await
        .expect("create");
    store
        .decide(
            "acme",
            created.request.id,
            OffsetDateTime::now_utc(),
            approver(),
            Decision::Deny,
            None,
        )
        .await
        .expect("deny");

    assert!(matches!(
        store
            .consume(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                &created.items[0].action,
                1,
                &claim(),
            )
            .await,
        Err(ApprovalStoreError::Approval(ApprovalError::NotApproved))
    ));
}

#[tokio::test]
async fn a_changed_payload_cannot_use_the_approval() {
    let store = InMemoryApprovalStore::new();
    let job = Uuid::new_v4();
    let created = store
        .create(new_approval(job, vec![action(job, 0, 10)]))
        .await
        .expect("create");
    store
        .decide(
            "acme",
            created.request.id,
            OffsetDateTime::now_utc(),
            approver(),
            Decision::Allow,
            None,
        )
        .await
        .expect("allow");

    // Different arguments produce a different action id, so the old
    // approval cannot be used for the re-planned action.
    let changed = action(job, 0, 11);
    assert!(matches!(
        store
            .consume(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                &changed,
                1,
                &claim()
            )
            .await,
        Err(ApprovalStoreError::Approval(ApprovalError::NotApproved))
    ));
}

#[tokio::test]
async fn an_expired_request_cannot_be_decided_consumed_or_listed() {
    let store = InMemoryApprovalStore::new();
    let job = Uuid::new_v4();
    let mut new = new_approval(job, vec![action(job, 0, 10)]);
    new.created_at = now() - time::Duration::hours(2);
    new.expires_at = now() - time::Duration::hours(1);
    let created = store.create(new).await.expect("create");

    assert!(matches!(
        store
            .decide(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                approver(),
                Decision::Allow,
                None
            )
            .await,
        Err(ApprovalStoreError::Approval(ApprovalError::Expired))
    ));
    assert!(matches!(
        store
            .consume(
                "acme",
                created.request.id,
                OffsetDateTime::now_utc(),
                &created.items[0].action,
                1,
                &claim(),
            )
            .await,
        Err(ApprovalStoreError::Approval(ApprovalError::Expired))
    ));
    assert!(
        store
            .get("acme", created.request.id)
            .await
            .expect("approval")
            .events
            .iter()
            .any(|event| event.kind == ApprovalEventKind::Expired),
        "consumption after expiry records the expired event"
    );
    assert!(
        store
            .pending("acme", OffsetDateTime::now_utc(), 10)
            .await
            .expect("pending")
            .is_empty()
    );
}

#[tokio::test]
async fn approvals_are_tenant_scoped() {
    let store = InMemoryApprovalStore::new();
    let job = Uuid::new_v4();
    let created = store
        .create(new_approval(job, vec![action(job, 0, 10)]))
        .await
        .expect("create");

    assert!(matches!(
        store
            .get("other", created.request.id)
            .await,
        Err(ApprovalStoreError::Approval(ApprovalError::NotFound))
    ));
    assert!(matches!(
        store
            .decide(
                "other",
                created.request.id,
                OffsetDateTime::now_utc(),
                approver(),
                Decision::Allow,
                None
            )
            .await,
        Err(ApprovalStoreError::Approval(ApprovalError::NotFound))
    ));
    assert!(
        store
            .pending("other", OffsetDateTime::now_utc(), 10)
            .await
            .expect("pending")
            .is_empty()
    );
}

#[tokio::test]
async fn an_identical_retry_returns_the_same_request() {
    let store = InMemoryApprovalStore::new();
    let job = Uuid::new_v4();
    let first = store
        .create(new_approval(job, vec![action(job, 0, 10)]))
        .await
        .expect("first");
    let retry = store
        .create(new_approval(job, vec![action(job, 0, 10)]))
        .await
        .expect("retry");

    assert_eq!(first.request.id, retry.request.id);
    assert_eq!(first.items[0].action.id, retry.items[0].action.id);
}

#[tokio::test]
async fn a_changed_payload_is_a_new_action_and_a_new_request() {
    let store = InMemoryApprovalStore::new();
    let job = Uuid::new_v4();
    let first = store
        .create(new_approval(job, vec![action(job, 0, 10)]))
        .await
        .expect("first");
    let changed = store
        .create(new_approval(job, vec![action(job, 0, 11)]))
        .await
        .expect("changed");

    assert_ne!(first.request.id, changed.request.id);
    assert_ne!(first.items[0].action.id, changed.items[0].action.id);
}
