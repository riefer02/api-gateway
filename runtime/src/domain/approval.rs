//! Action-bound approvals.
//!
//! An action intent is the immutable description of one thing an agent wants to
//! do. An approval request covers one or more intents; a single-action approval
//! and a manifest approval are the same records with different item counts.
//!
//! Nothing here does I/O. The store persists these types; the domain owns the
//! hash and the invariants.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use super::Actor;

/// Policy version written on runtime-generated action intents.
pub const APPROVAL_POLICY_VERSION: &str = "runtime-v1";

/// Bump when the canonical hash material changes. A stored hash is only
/// comparable to another hash from the same version.
pub const HASH_VERSION: u8 = 1;

const MAX_IDENTIFIER: usize = 128;
const MAX_TOOL: usize = 128;
const MAX_POLICY_VERSION: usize = 64;
const MAX_SUBJECT: usize = 512;
const MAX_REASON: usize = 1024;
const MAX_ARGUMENTS_BYTES: usize = 256 * 1024;
const MAX_ACTIONS: usize = 256;

pub(crate) fn permits_scopes(granted: &[String], required: &[String]) -> bool {
    required
        .iter()
        .all(|scope| granted.contains(scope))
}

mod hash_serde {
    use serde::{Deserialize as _, Deserializer, Serializer};

    use super::hex;

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        if value.len() != 64
            || !value
                .chars()
                .all(|character| character.is_ascii_hexdigit())
        {
            return Err(serde::de::Error::custom("expected a 32-byte hex hash"));
        }

        let mut bytes = [0_u8; 32];
        for (index, pair) in value
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .enumerate()
        {
            let pair = std::str::from_utf8(pair).map_err(serde::de::Error::custom)?;
            bytes[index] = u8::from_str_radix(pair, 16).map_err(serde::de::Error::custom)?;
        }

        Ok(bytes)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ApprovalError {
    #[error("invalid approval: {0}")]
    Invalid(&'static str),
    #[error("approval was already decided")]
    AlreadyDecided,
    #[error("approval has expired")]
    Expired,
    #[error("approval was revoked")]
    Revoked,
    #[error("approval was already revoked")]
    AlreadyRevoked,
    #[error("an outcome was already recorded for this attempt")]
    OutcomeAlreadyRecorded,
    #[error("the action is not approved")]
    NotApproved,
    #[error("the action was already consumed")]
    AlreadyConsumed,
    #[error("approval not found")]
    NotFound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskClass {
    Read,
    ArtifactWrite,
    ExternalCost,
    Sensitive,
}

impl RiskClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::ArtifactWrite => "artifact_write",
            Self::ExternalCost => "external_cost",
            Self::Sensitive => "sensitive",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "read" => Some(Self::Read),
            "artifact_write" => Some(Self::ArtifactWrite),
            "external_cost" => Some(Self::ExternalCost),
            "sensitive" => Some(Self::Sensitive),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    /// Exactly one action.
    Single,
    /// One or more actions, approved as an ordered set.
    Manifest,
}

impl ApprovalMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::Manifest => "manifest",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "single" => Some(Self::Single),
            "manifest" => Some(Self::Manifest),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Deny,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "allow" => Some(Self::Allow),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }
}

/// A deterministic id for one exact action. The payload hash is part of the id:
/// re-planning the same step with different arguments produces a different
/// action, so an old approval cannot be reused for the new payload.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct ActionId(String);

impl ActionId {
    pub fn new(
        job_id: Uuid,
        step_id: &str,
        action_index: u32,
        payload_hash: &[u8; 32],
    ) -> Result<Self, ApprovalError> {
        validate_step(step_id)?;
        if action_index > i32::MAX as u32 {
            return Err(ApprovalError::Invalid("action_index is too large"));
        }

        Ok(Self(format!(
            "{job_id}:{step_id}:{action_index}:{}",
            hex(payload_hash)
        )))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ActionId {
    type Error = ApprovalError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let mut parts = value.rsplitn(4, ':');
        let hash = parts
            .next()
            .ok_or(ApprovalError::Invalid("action id hash"))?;
        let index = parts
            .next()
            .ok_or(ApprovalError::Invalid("action id index"))?;
        let step = parts
            .next()
            .ok_or(ApprovalError::Invalid("action id step"))?;
        let job = parts
            .next()
            .ok_or(ApprovalError::Invalid("action id job"))?;

        if hash.len() != 64
            || !hash
                .chars()
                .all(|character| character.is_ascii_hexdigit())
        {
            return Err(ApprovalError::Invalid("action id hash"));
        }
        let job = Uuid::parse_str(job).map_err(|_| ApprovalError::Invalid("action id job"))?;
        validate_step(step)?;
        let index: u32 = index
            .parse()
            .map_err(|_| ApprovalError::Invalid("action id index"))?;
        if index > i32::MAX as u32 {
            return Err(ApprovalError::Invalid("action index is too large"));
        }

        Ok(Self(format!(
            "{job}:{step}:{index}:{}",
            hash.to_ascii_lowercase()
        )))
    }
}

fn micros(at: OffsetDateTime) -> OffsetDateTime {
    // Match Postgres `timestamptz`; the hash must survive a round trip.
    OffsetDateTime::from_unix_timestamp_nanos(at.unix_timestamp_nanos() / 1_000 * 1_000)
        .unwrap_or(at)
}

pub(crate) fn hex(bytes: &[u8; 32]) -> String {
    let mut rendered = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(rendered, "{byte:02x}");
    }
    rendered
}

impl std::fmt::Display for ActionId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

fn validate_step(step: &str) -> Result<(), ApprovalError> {
    if step.is_empty()
        || step.chars().count() > MAX_IDENTIFIER
        || !step.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.')
        })
    {
        return Err(ApprovalError::Invalid(
            "step_id must be 1..=128 ascii letters, digits, `_`, `-`, or `.`",
        ));
    }

    Ok(())
}

fn validate_text(value: &str, max: usize, field: &'static str) -> Result<(), ApprovalError> {
    if value.trim().is_empty() || value.chars().count() > max || value.chars().any(char::is_control)
    {
        return Err(ApprovalError::Invalid(field));
    }

    Ok(())
}

/// The immutable description of one action.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionIntent {
    pub id: ActionId,
    pub job_id: Uuid,
    pub step_id: String,
    pub action_index: u32,
    pub tool_name: String,
    pub arguments: Value,
    pub target: Option<String>,
    pub risk_classes: Vec<RiskClass>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    #[serde(with = "hash_serde")]
    pub payload_hash: [u8; 32],
    pub policy_version: String,
    pub created_at: OffsetDateTime,
}

impl std::fmt::Debug for ActionIntent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ActionIntent")
            .field("id", &self.id)
            .field("job_id", &self.job_id)
            .field("step_id", &self.step_id)
            .field("action_index", &self.action_index)
            .field("tool_name", &self.tool_name)
            .field("target", &self.target)
            .field("risk_classes", &self.risk_classes)
            .field("payload_hash", &hex(&self.payload_hash))
            .field("policy_version", &self.policy_version)
            .field("created_at", &self.created_at)
            .field("arguments", &"<redacted>")
            .finish()
    }
}

impl ActionIntent {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        job_id: Uuid,
        step_id: impl Into<String>,
        action_index: u32,
        tool_name: impl Into<String>,
        arguments: Value,
        target: Option<String>,
        mut risk_classes: Vec<RiskClass>,
        policy_version: impl Into<String>,
        created_at: OffsetDateTime,
    ) -> Result<Self, ApprovalError> {
        let step_id = step_id.into();
        let tool_name = tool_name.into();
        let policy_version = policy_version.into();

        if action_index > i32::MAX as u32 {
            return Err(ApprovalError::Invalid("action_index is too large"));
        }
        validate_text(&tool_name, MAX_TOOL, "tool_name")?;
        validate_text(&policy_version, MAX_POLICY_VERSION, "policy_version")?;
        if let Some(target) = &target {
            validate_text(target, MAX_IDENTIFIER, "target")?;
        }
        if risk_classes.is_empty() {
            return Err(ApprovalError::Invalid(
                "an action needs at least one risk class",
            ));
        }
        risk_classes.sort_by_key(|risk| risk.as_str());
        risk_classes.dedup();

        let payload_hash = payload_hash(
            job_id,
            &step_id,
            action_index,
            &tool_name,
            &arguments,
            target.as_deref(),
            &risk_classes,
            &[],
            &policy_version,
        )?;
        let id = ActionId::new(job_id, &step_id, action_index, &payload_hash)?;

        Ok(Self {
            id,
            job_id,
            step_id,
            action_index,
            tool_name,
            arguments,
            target,
            risk_classes,
            scopes: Vec::new(),
            payload_hash,
            policy_version,
            created_at: micros(created_at),
        })
    }

    /// Bind the caller's granted scopes to this action. Empty scopes keep the
    /// original hash so pre-scope rows remain verifiable; a non-empty set is
    /// part of the payload hash and cannot be added after approval.
    pub fn with_scopes(mut self, mut scopes: Vec<String>) -> Result<Self, ApprovalError> {
        scopes.sort();
        scopes.dedup();
        if scopes.len() > 64
            || scopes.iter().any(|scope| {
                scope.is_empty() || scope.len() > 256 || scope.chars().any(char::is_control)
            })
        {
            return Err(ApprovalError::Invalid("action scopes"));
        }

        let payload_hash = payload_hash(
            self.job_id,
            &self.step_id,
            self.action_index,
            &self.tool_name,
            &self.arguments,
            self.target.as_deref(),
            &self.risk_classes,
            &scopes,
            &self.policy_version,
        )?;
        self.id = ActionId::new(self.job_id, &self.step_id, self.action_index, &payload_hash)?;
        self.scopes = scopes;
        self.payload_hash = payload_hash;

        Ok(self)
    }

    /// Recomputes the hash from the stored fields. A store or a connector uses
    /// this before executing an action; a mismatch is a denial.
    pub fn verify_hash(&self) -> bool {
        payload_hash(
            self.job_id,
            &self.step_id,
            self.action_index,
            &self.tool_name,
            &self.arguments,
            self.target.as_deref(),
            &self.risk_classes,
            &self.scopes,
            &self.policy_version,
        )
        .is_ok_and(|hash| hash == self.payload_hash)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub id: Uuid,
    pub job_id: Uuid,
    pub tenant_id: String,
    pub customer_id: Option<String>,
    pub mode: ApprovalMode,
    #[serde(with = "hash_serde")]
    pub manifest_hash: [u8; 32],
    #[serde(with = "hash_serde")]
    pub request_hash: [u8; 32],
    pub requested_by: Actor,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

impl ApprovalRequest {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        job_id: Uuid,
        tenant_id: impl Into<String>,
        customer_id: Option<String>,
        mode: ApprovalMode,
        actions: &[ActionIntent],
        requested_by: Actor,
        created_at: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> Result<Self, ApprovalError> {
        let tenant_id = tenant_id.into();
        let created_at = micros(created_at);
        let expires_at = micros(expires_at);

        validate_text(&tenant_id, MAX_IDENTIFIER, "tenant_id")?;
        if let Some(customer) = &customer_id {
            validate_text(customer, MAX_IDENTIFIER, "customer_id")?;
        }
        validate_text(&requested_by.sub, MAX_SUBJECT, "requested_by")?;
        if let Some(iss) = &requested_by.iss {
            validate_text(iss, MAX_SUBJECT, "requested_by issuer")?;
        }
        if expires_at <= created_at {
            return Err(ApprovalError::Invalid(
                "expires_at must be after created_at",
            ));
        }
        match (mode, actions.len()) {
            (ApprovalMode::Single, 1) => {}
            (ApprovalMode::Manifest, count) if (1..=MAX_ACTIONS).contains(&count) => {}
            _ => {
                return Err(ApprovalError::Invalid(
                    "single approvals need one action; manifests need 1..=256",
                ));
            }
        }
        if actions
            .iter()
            .any(|action| action.job_id != job_id || !action.verify_hash())
        {
            return Err(ApprovalError::Invalid(
                "every action must belong to the request's job and verify its hash",
            ));
        }
        let mut ids = std::collections::HashSet::new();
        if actions
            .iter()
            .any(|action| !ids.insert(action.id.clone()))
        {
            return Err(ApprovalError::Invalid("duplicate action id"));
        }

        let id = Uuid::new_v4();
        let manifest_hash = manifest_hash(actions)?;
        let request_hash = request_hash(
            id,
            job_id,
            &tenant_id,
            customer_id.as_deref(),
            mode,
            &manifest_hash,
            &requested_by,
            created_at,
            expires_at,
        )?;

        Ok(Self {
            id,
            job_id,
            tenant_id,
            customer_id,
            mode,
            manifest_hash,
            request_hash,
            requested_by,
            created_at,
            expires_at,
        })
    }

    /// Recomputes the manifest hash from the ordered items. A store uses this
    /// after reading the items; a mismatch means the persisted set was edited.
    pub fn verify_manifest(&self, actions: &[ActionIntent]) -> bool {
        manifest_hash(actions).is_ok_and(|hash| hash == self.manifest_hash)
    }

    pub fn verify_request_hash(&self) -> bool {
        request_hash(
            self.id,
            self.job_id,
            &self.tenant_id,
            self.customer_id.as_deref(),
            self.mode,
            &self.manifest_hash,
            &self.requested_by,
            self.created_at,
            self.expires_at,
        )
        .is_ok_and(|hash| hash == self.request_hash)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalItem {
    pub action: ActionIntent,
    pub item_index: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalDecision {
    pub id: Uuid,
    pub approval_id: Uuid,
    pub approver: Actor,
    pub decision: Decision,
    pub reason: Option<String>,
    pub decided_at: OffsetDateTime,
    #[serde(with = "hash_serde")]
    pub decision_hash: [u8; 32],
}

impl ApprovalDecision {
    pub fn new(
        approval_id: Uuid,
        approver: Actor,
        decision: Decision,
        reason: Option<String>,
        decided_at: OffsetDateTime,
    ) -> Result<Self, ApprovalError> {
        validate_text(&approver.sub, MAX_SUBJECT, "approver")?;
        if let Some(iss) = &approver.iss {
            validate_text(iss, MAX_SUBJECT, "approver issuer")?;
        }
        if let Some(reason) = &reason {
            validate_text(reason, MAX_REASON, "reason")?;
        }
        let decided_at = micros(decided_at);

        let id = Uuid::new_v4();
        let decision_hash = decision_hash(
            id,
            approval_id,
            &approver,
            decision,
            reason.as_deref(),
            decided_at,
        )?;

        Ok(Self {
            id,
            approval_id,
            approver,
            decision,
            reason,
            decided_at,
            decision_hash,
        })
    }

    pub fn verify_hash(&self) -> bool {
        decision_hash(
            self.id,
            self.approval_id,
            &self.approver,
            self.decision,
            self.reason.as_deref(),
            self.decided_at,
        )
        .is_ok_and(|hash| hash == self.decision_hash)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalItemDecision {
    pub id: Uuid,
    pub approval_id: Uuid,
    pub action_id: ActionId,
    pub approver: Actor,
    pub decision: Decision,
    pub reason: Option<String>,
    pub decided_at: OffsetDateTime,
    #[serde(with = "hash_serde")]
    pub decision_hash: [u8; 32],
}

impl ApprovalItemDecision {
    pub fn new(
        approval_id: Uuid,
        action_id: ActionId,
        approver: Actor,
        decision: Decision,
        reason: Option<String>,
        decided_at: OffsetDateTime,
    ) -> Result<Self, ApprovalError> {
        validate_text(&approver.sub, MAX_SUBJECT, "approver")?;
        if let Some(iss) = &approver.iss {
            validate_text(iss, MAX_SUBJECT, "approver issuer")?;
        }
        if let Some(reason) = &reason {
            validate_text(reason, MAX_REASON, "reason")?;
        }
        let decided_at = micros(decided_at);

        let id = Uuid::new_v4();
        let decision_hash = item_decision_hash(
            id,
            approval_id,
            &action_id,
            &approver,
            decision,
            reason.as_deref(),
            decided_at,
        )?;

        Ok(Self {
            id,
            approval_id,
            action_id,
            approver,
            decision,
            reason,
            decided_at,
            decision_hash,
        })
    }

    pub fn verify_hash(&self) -> bool {
        item_decision_hash(
            self.id,
            self.approval_id,
            &self.action_id,
            &self.approver,
            self.decision,
            self.reason.as_deref(),
            self.decided_at,
        )
        .is_ok_and(|hash| hash == self.decision_hash)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalConsumption {
    pub approval_id: Uuid,
    pub action_id: ActionId,
    pub attempt: u32,
    pub consumed_at: OffsetDateTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalEventKind {
    Expired,
    Revoked,
    OutcomeSucceeded,
    OutcomeFailed,
    OutcomeUnknown,
    ReconciledExecuted,
    ReconciledNotExecuted,
}

impl ApprovalEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::OutcomeSucceeded => "outcome_succeeded",
            Self::OutcomeFailed => "outcome_failed",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::ReconciledExecuted => "reconciled_executed",
            Self::ReconciledNotExecuted => "reconciled_not_executed",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "expired" => Some(Self::Expired),
            "revoked" => Some(Self::Revoked),
            "outcome_succeeded" => Some(Self::OutcomeSucceeded),
            "outcome_failed" => Some(Self::OutcomeFailed),
            "outcome_unknown" => Some(Self::OutcomeUnknown),
            "reconciled_executed" => Some(Self::ReconciledExecuted),
            "reconciled_not_executed" => Some(Self::ReconciledNotExecuted),
            _ => None,
        }
    }

    pub fn is_outcome(self) -> bool {
        matches!(
            self,
            Self::OutcomeSucceeded | Self::OutcomeFailed | Self::OutcomeUnknown
        )
    }
}

/// An append-only lifecycle event. Revocation, expiry, and execution outcome
/// are new rows; they never edit the request or a consumption.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalEvent {
    pub id: Uuid,
    pub approval_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<ActionId>,
    pub kind: ApprovalEventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<Actor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u32>,
    #[serde(with = "time::serde::rfc3339")]
    pub happened_at: OffsetDateTime,
    #[serde(with = "hash_serde")]
    pub event_hash: [u8; 32],
}

impl ApprovalEvent {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        approval_id: Uuid,
        action_id: Option<ActionId>,
        kind: ApprovalEventKind,
        actor: Option<Actor>,
        reason: Option<String>,
        error_code: Option<String>,
        attempt: Option<u32>,
        happened_at: OffsetDateTime,
    ) -> Result<Self, ApprovalError> {
        if let Some(actor) = &actor {
            validate_text(&actor.sub, MAX_SUBJECT, "event actor")?;
            if let Some(iss) = &actor.iss {
                validate_text(iss, MAX_SUBJECT, "event actor issuer")?;
            }
        }
        if let Some(reason) = &reason {
            validate_text(reason, MAX_REASON, "event reason")?;
        }
        if let Some(error_code) = &error_code {
            validate_text(error_code, MAX_IDENTIFIER, "event error_code")?;
        }
        if matches!(
            kind,
            ApprovalEventKind::ReconciledExecuted | ApprovalEventKind::ReconciledNotExecuted
        ) && (action_id.is_none() || actor.is_none() || reason.is_none() || attempt.is_none())
        {
            return Err(ApprovalError::Invalid(
                "reconciliation requires an action, attempt, actor, and reason",
            ));
        }
        if kind.is_outcome() && action_id.is_none() {
            return Err(ApprovalError::Invalid(
                "an outcome event needs an action id",
            ));
        }
        if let Some(attempt) = attempt
            && attempt > i32::MAX as u32
        {
            return Err(ApprovalError::Invalid("event attempt is too large"));
        }

        let happened_at = micros(happened_at);
        let id = Uuid::new_v4();
        let event_hash = event_hash(
            id,
            approval_id,
            action_id.as_ref(),
            kind,
            actor.as_ref(),
            reason.as_deref(),
            error_code.as_deref(),
            attempt,
            happened_at,
        )?;

        Ok(Self {
            id,
            approval_id,
            action_id,
            kind,
            actor,
            reason,
            error_code,
            attempt,
            happened_at,
            event_hash,
        })
    }

    pub fn verify_hash(&self) -> bool {
        event_hash(
            self.id,
            self.approval_id,
            self.action_id.as_ref(),
            self.kind,
            self.actor.as_ref(),
            self.reason.as_deref(),
            self.error_code.as_deref(),
            self.attempt,
            self.happened_at,
        )
        .is_ok_and(|hash| hash == self.event_hash)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub request: ApprovalRequest,
    pub items: Vec<ApprovalItem>,
    pub decision: Option<ApprovalDecision>,
    pub item_decisions: Vec<ApprovalItemDecision>,
    pub consumptions: Vec<ApprovalConsumption>,
    pub events: Vec<ApprovalEvent>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalSummary {
    pub id: Uuid,
    pub job_id: Uuid,
    pub tenant_id: String,
    pub customer_id: Option<String>,
    pub mode: ApprovalMode,
    pub requested_by: Actor,
    pub item_count: usize,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

impl ApprovalRecord {
    pub fn summary(&self) -> ApprovalSummary {
        ApprovalSummary {
            id: self.request.id,
            job_id: self.request.job_id,
            tenant_id: self.request.tenant_id.clone(),
            customer_id: self.request.customer_id.clone(),
            mode: self.request.mode,
            requested_by: self.request.requested_by.clone(),
            item_count: self.items.len(),
            created_at: self.request.created_at,
            expires_at: self.request.expires_at,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn payload_hash(
    job_id: Uuid,
    step_id: &str,
    action_index: u32,
    tool_name: &str,
    arguments: &Value,
    target: Option<&str>,
    risk_classes: &[RiskClass],
    scopes: &[String],
    policy_version: &str,
) -> Result<[u8; 32], ApprovalError> {
    let risks: Vec<&str> = risk_classes
        .iter()
        .map(|risk| risk.as_str())
        .collect();
    let mut material = serde_json::json!({
        "version": HASH_VERSION,
        "job_id": job_id.to_string(),
        "step_id": step_id,
        "action_index": action_index,
        "tool": tool_name,
        "arguments": canonicalize(arguments),
        "target": target,
        "risk_classes": risks,
        "policy_version": policy_version,
    });
    if !scopes.is_empty()
        && let Some(object) = material.as_object_mut()
    {
        object.insert(
            "scopes".to_owned(),
            serde_json::Value::Array(
                scopes
                    .iter()
                    .map(|scope| serde_json::Value::String(scope.clone()))
                    .collect(),
            ),
        );
    }

    hash_json(&material)
}

fn manifest_hash(actions: &[ActionIntent]) -> Result<[u8; 32], ApprovalError> {
    let mut material = Vec::with_capacity(16 + actions.len() * 32);
    material.extend_from_slice(b"approval-manifest-v1");
    material.extend_from_slice(&(actions.len() as u64).to_be_bytes());

    for action in actions {
        material.extend_from_slice(&action.payload_hash);
    }

    Ok(Sha256::digest(&material).into())
}

#[allow(clippy::too_many_arguments)]
fn request_hash(
    id: Uuid,
    job_id: Uuid,
    tenant_id: &str,
    customer_id: Option<&str>,
    mode: ApprovalMode,
    manifest_hash: &[u8; 32],
    requested_by: &Actor,
    created_at: OffsetDateTime,
    expires_at: OffsetDateTime,
) -> Result<[u8; 32], ApprovalError> {
    let material = serde_json::json!({
        "version": HASH_VERSION,
        "id": id.to_string(),
        "job_id": job_id.to_string(),
        "tenant_id": tenant_id,
        "customer_id": customer_id,
        "mode": mode.as_str(),
        "manifest_hash": hex(manifest_hash),
        "requested_by": requested_by,
        "created_at": created_at.unix_timestamp_nanos(),
        "expires_at": expires_at.unix_timestamp_nanos(),
    });

    hash_json(&material)
}

#[allow(clippy::too_many_arguments)]
fn decision_hash(
    id: Uuid,
    approval_id: Uuid,
    approver: &Actor,
    decision: Decision,
    reason: Option<&str>,
    decided_at: OffsetDateTime,
) -> Result<[u8; 32], ApprovalError> {
    let material = serde_json::json!({
        "version": HASH_VERSION,
        "id": id.to_string(),
        "approval_id": approval_id.to_string(),
        "approver": approver,
        "decision": decision.as_str(),
        "reason": reason,
        "decided_at": decided_at.unix_timestamp_nanos(),
    });

    hash_json(&material)
}

#[allow(clippy::too_many_arguments)]
fn item_decision_hash(
    id: Uuid,
    approval_id: Uuid,
    action_id: &ActionId,
    approver: &Actor,
    decision: Decision,
    reason: Option<&str>,
    decided_at: OffsetDateTime,
) -> Result<[u8; 32], ApprovalError> {
    let material = serde_json::json!({
        "version": HASH_VERSION,
        "id": id.to_string(),
        "approval_id": approval_id.to_string(),
        "action_id": action_id.as_str(),
        "approver": approver,
        "decision": decision.as_str(),
        "reason": reason,
        "decided_at": decided_at.unix_timestamp_nanos(),
    });

    hash_json(&material)
}

#[allow(clippy::too_many_arguments)]
fn event_hash(
    id: Uuid,
    approval_id: Uuid,
    action_id: Option<&ActionId>,
    kind: ApprovalEventKind,
    actor: Option<&Actor>,
    reason: Option<&str>,
    error_code: Option<&str>,
    attempt: Option<u32>,
    happened_at: OffsetDateTime,
) -> Result<[u8; 32], ApprovalError> {
    let material = serde_json::json!({
        "version": HASH_VERSION,
        "id": id.to_string(),
        "approval_id": approval_id.to_string(),
        "action_id": action_id.map(ActionId::as_str),
        "kind": kind.as_str(),
        "actor": actor,
        "reason": reason,
        "error_code": error_code,
        "attempt": attempt,
        "happened_at": happened_at.unix_timestamp_nanos(),
    });

    hash_json(&material)
}

fn hash_json(value: &Value) -> Result<[u8; 32], ApprovalError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|_| ApprovalError::Invalid("could not canonicalize the action"))?;
    if bytes.len() > MAX_ARGUMENTS_BYTES {
        return Err(ApprovalError::Invalid("action arguments are too large"));
    }

    Ok(Sha256::digest(&bytes).into())
}

/// Sort object keys recursively so the hash is independent of insertion order.
/// `serde_json::Map` is a `BTreeMap` without `preserve_order`, but doing this
/// explicitly keeps the hash stable if that feature is ever enabled.
fn canonicalize(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut sorted = serde_json::Map::new();
            for key in keys {
                sorted.insert(key.clone(), canonicalize(&map[key]));
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn now() -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    fn action(arguments: Value) -> ActionIntent {
        action_at(0, arguments)
    }

    fn requester() -> Actor {
        Actor {
            sub: "user-1".to_owned(),
            iss: None,
        }
    }

    fn action_at(index: u32, arguments: Value) -> ActionIntent {
        ActionIntent::new(
            Uuid::nil(),
            "reconcile",
            index,
            "invoice.update",
            arguments,
            Some("invoice:42".to_owned()),
            vec![RiskClass::ArtifactWrite],
            "policy-1",
            now(),
        )
        .expect("action")
    }

    #[test]
    fn the_payload_hash_is_independent_of_object_key_order() {
        let first = action(json!({"amount": 10, "status": "open"}));
        let second = action(json!({"status": "open", "amount": 10}));

        assert_eq!(first.payload_hash, second.payload_hash);
        assert!(first.verify_hash());
    }

    #[test]
    fn the_payload_hash_changes_with_the_action() {
        let first = action(json!({"amount": 10}));
        let second = action(json!({"amount": 11}));

        assert_ne!(first.payload_hash, second.payload_hash);
    }

    #[test]
    fn action_scopes_are_sorted_and_bound_to_the_hash() {
        let base = action(json!({"amount": 10}));
        let scoped = base
            .clone()
            .with_scopes(vec!["write".to_owned(), "read".to_owned()])
            .expect("scopes");
        assert_eq!(scoped.scopes, ["read", "write"]);
        assert_ne!(base.payload_hash, scoped.payload_hash);
        assert_ne!(base.id, scoped.id);
        assert!(scoped.verify_hash());
        assert!(
            base.clone()
                .with_scopes(vec!["bad\nscope".to_owned()])
                .is_err()
        );
    }

    #[test]
    fn the_action_id_is_deterministic_and_rejects_bad_steps() {
        let hash = [0_u8; 32];
        let id = ActionId::new(Uuid::nil(), "reconcile", 2, &hash).expect("id");
        assert_eq!(
            id.as_str(),
            format!(
                "00000000-0000-0000-0000-000000000000:reconcile:2:{}",
                "0".repeat(64)
            )
        );
        assert!(ActionId::new(Uuid::nil(), "bad:step", 0, &hash).is_err());
        assert!(ActionId::new(Uuid::nil(), "", 0, &hash).is_err());
    }

    #[test]
    fn a_single_request_needs_one_action_and_a_manifest_needs_a_set() {
        let one = action_at(0, json!({"amount": 1}));
        let two = action_at(1, json!({"amount": 2}));

        assert!(
            ApprovalRequest::new(
                Uuid::nil(),
                "acme",
                None,
                ApprovalMode::Single,
                std::slice::from_ref(&one),
                requester(),
                now(),
                now() + time::Duration::hours(1),
            )
            .is_ok()
        );
        assert!(
            ApprovalRequest::new(
                Uuid::nil(),
                "acme",
                None,
                ApprovalMode::Single,
                &[one.clone(), two.clone()],
                requester(),
                now(),
                now() + time::Duration::hours(1),
            )
            .is_err()
        );
        assert!(
            ApprovalRequest::new(
                Uuid::nil(),
                "acme",
                None,
                ApprovalMode::Manifest,
                &[one, two],
                requester(),
                now(),
                now() + time::Duration::hours(1),
            )
            .is_ok()
        );
    }

    #[test]
    fn the_manifest_hash_changes_with_order() {
        let first = action_at(0, json!({"amount": 1}));
        let second = action_at(1, json!({"amount": 2}));
        let forward = ApprovalRequest::new(
            Uuid::nil(),
            "acme",
            None,
            ApprovalMode::Manifest,
            &[first.clone(), second.clone()],
            requester(),
            now(),
            now() + time::Duration::hours(1),
        )
        .expect("forward");
        let reverse = ApprovalRequest::new(
            Uuid::nil(),
            "acme",
            None,
            ApprovalMode::Manifest,
            &[second, first],
            requester(),
            now(),
            now() + time::Duration::hours(1),
        )
        .expect("reverse");

        assert_ne!(forward.manifest_hash, reverse.manifest_hash);
    }

    #[test]
    fn a_mutated_action_or_request_fails_verification() {
        let mut action = action(json!({"amount": 10}));
        action.arguments = json!({"amount": 99});
        assert!(!action.verify_hash());
        assert!(
            ApprovalRequest::new(
                Uuid::nil(),
                "acme",
                None,
                ApprovalMode::Single,
                std::slice::from_ref(&action),
                requester(),
                now(),
                now() + time::Duration::hours(1),
            )
            .is_err()
        );

        let original = action_at(0, json!({"amount": 10}));
        let mut request = ApprovalRequest::new(
            Uuid::nil(),
            "acme",
            None,
            ApprovalMode::Single,
            &[original],
            requester(),
            now(),
            now() + time::Duration::hours(1),
        )
        .expect("request");
        request.tenant_id = "other".to_owned();
        assert!(!request.verify_request_hash());
    }

    #[test]
    fn debug_never_prints_the_action_arguments() {
        let rendered = format!("{:?}", action(json!({"secret": "do-not-log"})));
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("do-not-log"));
    }

    #[test]
    fn an_action_id_round_trips_and_rejects_malformed_values() {
        let action = action(json!({"amount": 10}));
        let encoded = serde_json::to_string(&action.id).expect("serialize");
        let decoded: ActionId = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, action.id);
        assert!(serde_json::from_str::<ActionId>(r#""not-an-id""#).is_err());
    }

    #[test]
    fn the_decision_hash_covers_the_id_and_time() {
        let mut decision =
            ApprovalDecision::new(Uuid::nil(), requester(), Decision::Allow, None, now())
                .expect("decision");
        assert!(decision.verify_hash());
        decision.decided_at += time::Duration::seconds(1);
        assert!(!decision.verify_hash());
    }

    #[test]
    fn a_decision_is_bound_to_the_approver_and_decision() {
        let allow = ApprovalDecision::new(
            Uuid::nil(),
            Actor {
                sub: "approver-1".to_owned(),
                iss: None,
            },
            Decision::Allow,
            Some("looks right".to_owned()),
            now(),
        )
        .expect("decision");
        let deny = ApprovalDecision::new(
            Uuid::nil(),
            Actor {
                sub: "approver-1".to_owned(),
                iss: None,
            },
            Decision::Deny,
            Some("looks right".to_owned()),
            now(),
        )
        .expect("decision");

        assert_ne!(allow.decision_hash, deny.decision_hash);
    }
}
