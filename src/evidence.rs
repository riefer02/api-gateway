//! Projection of a gateway data-audit row into the cross-service evidence
//! envelope. This deliberately does not define a second event model: the
//! existing audit event, its `detail`, and its `request_id` are the source of
//! truth. The envelope only names the fields a different service needs.

use serde::Serialize;
use serde_json::Value;
use time::format_description::well_known::Rfc3339;

use crate::audit::DataAuditEntry;

pub(crate) use crate::audit::EVIDENCE_SCHEMA_VERSION as SCHEMA_VERSION;

const GATEWAY_EVENT_TYPE: &str = "gateway.admission";

/// A borrowed view. Serialize it once; it owns only the formatted timestamp
/// and, for legacy rows without a request id, a fallback event id.
#[derive(Debug, Serialize)]
pub(crate) struct EvidenceView<'a> {
    schema_version: u8,
    event_id: String,
    occurred_at: String,
    service: Service<'a>,
    environment: &'a str,
    tenant_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    actor: Option<Actor<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    run_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    job_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trace_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    span_id: Option<&'a str>,
    event_type: &'static str,
    decision: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<&'a str>,
    detail: Value,
}

#[derive(Debug, Serialize)]
struct Service<'a> {
    name: &'static str,
    version: &'a str,
}

#[derive(Debug, Serialize)]
struct Actor<'a> {
    sub: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    iss: Option<&'a str>,
}

impl<'a> EvidenceView<'a> {
    pub(crate) fn from_entry(entry: &'a DataAuditEntry, environment: &'a str) -> Self {
        // Prefer the producer's recorded metadata. A fallback is needed only
        // for rows written before the sink stamped it.
        let environment = detail_str(&entry.event.detail, "environment").unwrap_or(environment);
        let version =
            detail_str(&entry.event.detail, "service_version").unwrap_or(env!("CARGO_PKG_VERSION"));
        let schema_version = entry
            .event
            .detail
            .get("schema_version")
            .and_then(Value::as_u64)
            .and_then(|version| u8::try_from(version).ok())
            .unwrap_or(SCHEMA_VERSION);

        Self {
            schema_version,
            // The row is the event. Reusing its identity avoids a second,
            // parallel notion of "which audit event is this".
            event_id: entry.event_id(),
            occurred_at: entry
                .event
                .occurred_at
                .format(&Rfc3339)
                .unwrap_or_default(),
            service: Service {
                name: env!("CARGO_PKG_NAME"),
                version,
            },
            environment,
            tenant_id: &entry.event.tenant_id,
            subject: entry.event.subject.as_deref(),
            actor: entry
                .event
                .assistant
                .as_deref()
                .map(|sub| Actor { sub, iss: None }),
            request_id: entry.event.request_id.as_deref(),
            run_id: entry.event.run_id.as_deref(),
            job_id: detail_str(&entry.event.detail, "job_id"),
            trace_id: entry.event.trace_id.as_deref(),
            span_id: entry.event.span_id.as_deref(),
            event_type: GATEWAY_EVENT_TYPE,
            decision: &entry.event.decision,
            rule: entry.event.sequence_rule.as_deref(),
            detail: admission_detail(&entry.event),
        }
    }
}

/// The admission vocabulary in `docs/observability-evidence.md` names route,
/// method, and tool. They are typed columns on the audit row, so the exporter
/// projects them into `detail` instead of losing them.
fn admission_detail(event: &crate::audit::DataAuditEvent) -> Value {
    let mut detail = without_promoted_fields(&event.detail);

    if !detail.is_object() {
        detail = Value::Object(serde_json::Map::new());
    }

    if let Some(object) = detail.as_object_mut() {
        if let Some(route) = &event.route_id {
            object.insert("route_id".to_owned(), Value::String(route.clone()));
        }
        if let Some(method) = &event.mcp_method {
            object.insert("mcp_method".to_owned(), Value::String(method.clone()));
        }
        if let Some(tool) = &event.tool_name {
            object.insert("tool_name".to_owned(), Value::String(tool.clone()));
        }
        object.insert(
            "auth_method".to_owned(),
            Value::String(event.auth_method.clone()),
        );
        if let Some(status) = event.status {
            object.insert("status".to_owned(), Value::from(status));
        }
        if let Some(latency) = event.latency_ms {
            object.insert("latency_ms".to_owned(), Value::from(latency));
        }
    }

    detail
}

/// The envelope names producer metadata and `job_id` at the top level; do not
/// repeat them inside `detail`. Run/trace/rule are columns, so they cannot
/// appear here.
fn without_promoted_fields(detail: &Value) -> Value {
    let mut detail = detail.clone();

    if let Some(object) = detail.as_object_mut() {
        for key in ["environment", "service_version", "schema_version", "job_id"] {
            object.remove(key);
        }
    }

    detail
}

fn detail_str<'a>(detail: &'a Value, key: &str) -> Option<&'a str> {
    detail.get(key).and_then(Value::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> DataAuditEntry {
        DataAuditEntry {
            id: 42,
            event: crate::audit::DataAuditEvent {
                occurred_at: time::OffsetDateTime::now_utc(),
                tenant_id: "tenant-a".to_owned(),
                subject: Some("user-1".to_owned()),
                assistant: Some("client-1".to_owned()),
                auth_method: "oauth".to_owned(),
                mcp_method: Some("tools/call".to_owned()),
                route_id: Some("mcp".to_owned()),
                tool_name: Some("search".to_owned()),
                decision: "allow".to_owned(),
                status: Some(200),
                latency_ms: Some(3),
                request_id: Some("req-1".to_owned()),
                token_id: None,
                run_id: Some("run-1".to_owned()),
                sequence_rule: Some("max_calls".to_owned()),
                trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736".to_owned()),
                span_id: Some("00f067aa0ba902b7".to_owned()),
                detail: serde_json::json!({}),
            },
        }
    }

    #[test]
    fn the_envelope_projects_the_audit_read_model() {
        let value = serde_json::to_value(EvidenceView::from_entry(&entry(), "development"))
            .expect("serialized");

        assert_eq!(value["schema_version"], SCHEMA_VERSION);
        assert_eq!(value["event_id"], "data-audit-42");
        assert_eq!(value["request_id"], "req-1");
        assert_eq!(value["tenant_id"], "tenant-a");
        assert_eq!(value["subject"], "user-1");
        assert_eq!(value["actor"]["sub"], "client-1");
        assert_eq!(value["run_id"], "run-1");
        assert_eq!(value["rule"], "max_calls");
        assert_eq!(value["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(value["event_type"], "gateway.admission");
        assert_eq!(value["detail"]["route_id"], "mcp");
        assert_eq!(value["detail"]["mcp_method"], "tools/call");
        assert_eq!(value["detail"]["tool_name"], "search");
        assert_eq!(value["detail"]["status"], 200);
        assert_eq!(value["detail"]["latency_ms"], 3);
        assert_eq!(value["detail"]["auth_method"], "oauth");
        assert_eq!(value["environment"], "development");
        assert_eq!(value["service"]["name"], env!("CARGO_PKG_NAME"));
        assert!(
            value["detail"].get("run_id").is_none()
                && value["detail"]
                    .get("event_id")
                    .is_none(),
            "promoted fields must not be repeated in detail"
        );
    }

    #[test]
    fn producer_metadata_beats_the_exporter_defaults() {
        let mut entry = entry();
        entry.event.run_id = Some("run-1".to_owned());
        entry.event.detail = serde_json::json!({
            "environment": "staging",
            "service_version": "9.9.9"
        });

        let value = serde_json::to_value(EvidenceView::from_entry(&entry, "development"))
            .expect("serialized");

        assert_eq!(value["environment"], "staging");
        assert_eq!(value["service"]["version"], "9.9.9");
        assert_eq!(value["run_id"], "run-1");
        assert!(
            value["detail"]
                .get("environment")
                .is_none()
                && value["detail"]
                    .get("service_version")
                    .is_none(),
            "producer metadata belongs at the top level"
        );
    }

    #[test]
    fn the_envelope_omits_absent_optional_fields() {
        let mut entry = entry();
        entry.event.subject = None;
        entry.event.assistant = None;
        entry.event.request_id = None;
        entry.event.run_id = None;
        entry.event.sequence_rule = None;
        entry.event.trace_id = None;
        entry.event.span_id = None;
        entry.event.detail = serde_json::json!({});

        let value =
            serde_json::to_value(EvidenceView::from_entry(&entry, "test")).expect("serialized");

        assert!(value.get("subject").is_none());
        assert!(value.get("actor").is_none());
        assert!(value.get("request_id").is_none());
        assert!(value.get("run_id").is_none());
        assert!(value.get("rule").is_none());
        assert_eq!(value["event_id"], "data-audit-42");
    }

    #[test]
    fn the_schema_and_the_view_agree() {
        let schema: Value = serde_json::from_str(include_str!("../schemas/evidence-event.v1.json"))
            .expect("schema is JSON");
        let required = schema["required"]
            .as_array()
            .expect("required array");
        let properties = schema["properties"]
            .as_object()
            .expect("properties object");

        for field in required {
            let field = field.as_str().expect("required string");
            assert!(
                properties.contains_key(field),
                "required field `{field}` is not in properties"
            );
        }

        let value =
            serde_json::to_value(EvidenceView::from_entry(&entry(), "test")).expect("serialized");
        for field in value
            .as_object()
            .expect("object")
            .keys()
        {
            assert!(
                properties.contains_key(field),
                "view emits `{field}` but the schema does not define it"
            );
        }
    }

    #[test]
    fn the_example_gateway_and_runtime_events_join() {
        let schema: Value = serde_json::from_str(include_str!("../schemas/evidence-event.v1.json"))
            .expect("schema is JSON");
        let required: Vec<&str> = schema["required"]
            .as_array()
            .expect("required array")
            .iter()
            .map(|field| field.as_str().expect("required string"))
            .collect();
        let properties = schema["properties"]
            .as_object()
            .expect("properties object");

        let events: Vec<Value> = include_str!("../schemas/evidence-event.v1.example.jsonl")
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("example line is JSON"))
            .collect();

        assert_eq!(events.len(), 3);

        for event in &events {
            for field in &required {
                assert!(
                    event.get(field).is_some(),
                    "example is missing required `{field}`"
                );
            }

            for field in event
                .as_object()
                .expect("object")
                .keys()
            {
                assert!(
                    properties.contains_key(field),
                    "example uses undefined field `{field}`"
                );
            }
        }

        let gateway = events
            .iter()
            .find(|event| event["event_type"] == "gateway.admission")
            .expect("gateway event");
        let accepted = events
            .iter()
            .find(|event| event["event_type"] == "runtime.job.accepted")
            .expect("accepted event");
        let terminal = events
            .iter()
            .find(|event| event["event_type"] == "runtime.job.succeeded")
            .expect("terminal event");

        assert_eq!(gateway["event_id"], "data-audit-1");
        assert_eq!(gateway["request_id"], "req-demo-1");
        assert_eq!(
            accepted["request_id"], gateway["request_id"],
            "the runtime records the gateway request as its parent"
        );
        assert_eq!(
            accepted["trace_id"], gateway["trace_id"],
            "the runtime continues the admission trace"
        );
        assert_eq!(accepted["span_id"], gateway["span_id"]);
        assert_eq!(accepted["job_id"], terminal["job_id"]);
        assert_eq!(terminal["outcome"], "succeeded");
    }
}
