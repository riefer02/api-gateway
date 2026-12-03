//! MCP-aware policy: the smallest amount of JSON-RPC the gateway needs to
//! enforce tool allowlists and filter discovery responses.
//!
//! This is deliberately not an MCP implementation. The gateway reads the
//! envelope, decides whether a tool may be called, and leaves every protocol
//! semantic to the upstream server.

pub(crate) mod schema;

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{
    Deserialize, Serialize,
    de::{self, Deserializer, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Value, json, value::RawValue};
use std::fmt;

const MAX_ROLES: usize = 256;
const MAX_TOOLS_PER_ROLE: usize = 1_024;
const MAX_NAME_LEN: usize = 256;
const MAX_BATCH: usize = 64;
const MAX_TOTAL_TOOLS: usize = 4_096;
const MAX_SEQUENCE_RULES: usize = 64;
const MAX_SEQUENCE_THEN: usize = 64;
const MAX_UNIT_COSTS: usize = 256;
/// Hard ceiling on a run's distinct-tool set. It also bounds a `*` grant,
/// which has no bounded set of tool names of its own.
pub(crate) const MAX_DISTINCT_TOOLS: u64 = 4_096;

/// Stored on the route as JSONB, validated on write and again at compile time.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ToolPolicy {
    #[serde(default)]
    pub(crate) mode: ToolMode,
    /// Role name to tool names. `*` as a role matches every caller; `*` as a
    /// tool name allows every tool for that role.
    #[serde(default)]
    pub(crate) roles: HashMap<String, Vec<String>>,
    /// Optional per-run sequence policy. Honoured only for `allow_list`
    /// routes; omitted means the route behaves exactly as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sequence: Option<SequencePolicy>,
}

/// A run-level policy evaluated before dispatch. The run is the only scope;
/// there is no window field to choose another one.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SequencePolicy {
    /// Require an issuer-signed run ID for every tool call on this route.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) require_run_grant: bool,
    #[serde(default)]
    pub(crate) max_calls: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) max_cost_micros: Option<u64>,
    #[serde(default)]
    pub(crate) max_distinct_tools: Option<u64>,
    /// Ordered rules: once a tool matching `tool` has been called in the run,
    /// later tools matching one of `then` are denied.
    #[serde(default)]
    pub(crate) deny_after: Vec<DenyAfter>,
    /// Optional integer cost per tool, in micros. `*` is the default for tools
    /// without an exact entry. Never used to infer payload content.
    #[serde(default)]
    pub(crate) unit_cost_micros: HashMap<String, u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DenyAfter {
    pub(crate) tool: String,
    pub(crate) then: Vec<String>,
}

/// The fixed vocabulary a sequence denial may use. The names are wire and
/// database values; do not rename one without a migration. Rows written by an
/// earlier release may still carry the legacy `max_units` value; it is read as
/// a string and is no longer emitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SequenceRule {
    MaxCalls,
    MaxCost,
    MaxDistinctTools,
    DenyAfter,
}

impl SequenceRule {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::MaxCalls => "max_calls",
            Self::MaxCost => "max_cost_micros",
            Self::MaxDistinctTools => "max_distinct_tools",
            Self::DenyAfter => "deny_after",
        }
    }
}

impl SequencePolicy {
    pub(crate) fn validate(&self) -> Result<(), String> {
        for (name, value) in [
            ("max_calls", self.max_calls),
            ("max_cost_micros", self.max_cost_micros),
            ("max_distinct_tools", self.max_distinct_tools),
        ] {
            if value.is_some_and(|value| value > i64::MAX as u64) {
                return Err(format!("{name} must fit in a signed 64-bit integer"));
            }
        }

        if self
            .max_distinct_tools
            .is_some_and(|max| max > MAX_DISTINCT_TOOLS)
        {
            return Err(format!(
                "max_distinct_tools must not exceed {MAX_DISTINCT_TOOLS}"
            ));
        }

        if self.deny_after.len() > MAX_SEQUENCE_RULES {
            return Err(format!(
                "sequence policy may name at most {MAX_SEQUENCE_RULES} deny_after rules"
            ));
        }

        for rule in &self.deny_after {
            validate_tool_pattern("deny_after.tool", &rule.tool)?;

            if rule.then.is_empty() {
                return Err("deny_after.then must name at least one tool pattern".to_owned());
            }

            if rule.then.len() > MAX_SEQUENCE_THEN {
                return Err(format!(
                    "deny_after.then may name at most {MAX_SEQUENCE_THEN} patterns"
                ));
            }

            for pattern in &rule.then {
                validate_tool_pattern("deny_after.then", pattern)?;
            }
        }

        if self.max_cost_micros.is_some() && !self.unit_cost_micros.contains_key("*") {
            return Err("max_cost_micros requires an explicit default tool cost (*)".to_owned());
        }

        if self.unit_cost_micros.len() > MAX_UNIT_COSTS {
            return Err(format!(
                "unit_cost_micros may name at most {MAX_UNIT_COSTS} tools"
            ));
        }

        for (tool, cost) in &self.unit_cost_micros {
            validate_name("unit_cost_micros tool", tool)?;

            if tool != "*" && tool.contains('*') {
                return Err("unit_cost_micros keys must be exact tool names or `*`".to_owned());
            }

            if *cost > i64::MAX as u64 {
                return Err(
                    "unit_cost_micros values must fit in a signed 64-bit integer".to_owned(),
                );
            }
        }

        Ok(())
    }

    /// The integer cost recorded for one call. Exact names win, then `*`.
    pub(crate) fn cost_for(&self, tool: &str) -> u64 {
        self.unit_cost_micros
            .get(tool)
            .copied()
            .or_else(|| self.unit_cost_micros.get("*").copied())
            .unwrap_or(0)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ToolMode {
    /// Do not parse the body; the upstream owns tool authorization.
    #[default]
    Off,
    /// Only tools granted to one of the caller's roles may be called and listed.
    AllowList,
}

impl ToolPolicy {
    pub(crate) fn is_enforcing(&self) -> bool {
        self.mode == ToolMode::AllowList
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.roles.len() > MAX_ROLES {
            return Err(format!("tool policy may name at most {MAX_ROLES} roles"));
        }

        if self
            .roles
            .values()
            .map(Vec::len)
            .sum::<usize>()
            > MAX_TOTAL_TOOLS
        {
            return Err(format!(
                "tool policy may name at most {MAX_TOTAL_TOOLS} tool grants"
            ));
        }

        for (role, tools) in &self.roles {
            validate_name("role", role)?;

            if tools.len() > MAX_TOOLS_PER_ROLE {
                return Err(format!(
                    "role `{role}` may name at most {MAX_TOOLS_PER_ROLE} tools"
                ));
            }

            for tool in tools {
                validate_name("tool", tool)?;
            }
        }

        if self.is_enforcing() && self.roles.is_empty() {
            return Err("an allow-list policy must grant at least one role".to_owned());
        }

        if let Some(sequence) = &self.sequence {
            if !self.is_enforcing() {
                return Err("a sequence policy requires mode `allow_list`".to_owned());
            }

            sequence.validate()?;
        }

        Ok(())
    }

    /// Resolves the caller's roles into a concrete tool set.
    pub(crate) fn allowed_tools(&self, roles: &HashSet<String>) -> AllowedTools {
        if !self.is_enforcing() {
            return AllowedTools::All;
        }

        let mut allowed = HashSet::new();

        for (role, tools) in &self.roles {
            if role != "*" && !roles.contains(role) {
                continue;
            }

            if tools.iter().any(|tool| tool == "*") {
                return AllowedTools::All;
            }

            allowed.extend(tools.iter().cloned());
        }

        AllowedTools::Set(allowed)
    }
}

fn validate_name(kind: &str, value: &str) -> Result<(), String> {
    let value = value.trim();

    if value.is_empty() {
        return Err(format!("{kind} name must not be empty"));
    }

    if value.len() > MAX_NAME_LEN {
        return Err(format!("{kind} name exceeds {MAX_NAME_LEN} characters"));
    }

    if value.chars().any(char::is_control) {
        return Err(format!("{kind} name must not contain control characters"));
    }

    Ok(())
}

/// A tool pattern is an exact name or a single trailing `*` prefix. Keeping
/// the syntax this small makes matching deterministic and reviewable.
fn validate_tool_pattern(kind: &str, pattern: &str) -> Result<(), String> {
    validate_name(kind, pattern)?;

    let stars = pattern
        .chars()
        .filter(|character| *character == '*')
        .count();

    if stars > 1 || (stars == 1 && !pattern.ends_with('*')) {
        return Err(format!(
            "{kind} may contain at most one `*`, and only as the final character"
        ));
    }

    Ok(())
}

pub(crate) fn tool_pattern_matches(pattern: &str, tool: &str) -> bool {
    if pattern == "*" {
        return true;
    }

    match pattern.strip_suffix('*') {
        Some(prefix) => tool.starts_with(prefix),
        None => pattern == tool,
    }
}

#[derive(Clone, Debug)]
pub(crate) enum AllowedTools {
    All,
    Set(HashSet<String>),
}

impl AllowedTools {
    pub(crate) fn allows(&self, tool: &str) -> bool {
        match self {
            Self::All => true,
            Self::Set(tools) => tools.contains(tool),
        }
    }

    pub(crate) fn is_all(&self) -> bool {
        matches!(self, Self::All)
    }
}

/// Where a learned tool schema is recorded.
///
/// A named pair rather than a tuple so the call site says which string is the
/// upstream, and so schema pinning can be added here without changing the
/// filter's shape again.
#[derive(Clone)]
pub(crate) struct SchemaSink {
    pub(crate) cache: std::sync::Arc<schema::SchemaCache>,
    /// The upstream the listed tools belong to; schemas are scoped by it.
    pub(crate) upstream: String,
}

/// Response filtering instructions for a `tools/list` request.
#[derive(Clone)]
pub(crate) struct ToolFilter {
    /// Shared, not cloned: building the set is already per request, and a
    /// second copy of up to a thousand names for the response path is pure
    /// overhead.
    pub(crate) allowed: std::sync::Arc<AllowedTools>,
    /// `tools/list` must return a `result.tools` array; discovery and error
    /// envelopes must pass through unchanged.
    pub(crate) require_tools: bool,
    /// `None` disables schema learning, and therefore input validation.
    pub(crate) schemas: Option<SchemaSink>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum McpError {
    /// The body is not a single JSON-RPC request or a bounded batch.
    Malformed(&'static str),
    /// The request calls a tool this caller may not use.
    Denied { tool: String, id: Option<Value> },
    /// The call named a tool the caller may use, but with arguments the tool's
    /// advertised schema refuses.
    InvalidArguments {
        tool: String,
        id: Option<Value>,
        reason: String,
    },
}

impl McpError {
    pub(crate) fn message(&self) -> String {
        match self {
            Self::Malformed(reason) => format!("invalid MCP request: {reason}"),
            Self::Denied { tool, .. } => {
                format!("tool `{tool}` is not permitted for this user")
            }
            Self::InvalidArguments { tool, reason, .. } => {
                format!("tool `{tool}`: {reason}")
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct RpcMessage {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Option<Value>,
}

/// One `tools/call` in a request. Arguments are validated while parsing and
/// deliberately not stored: keeping them would mean copying a subtree that can
/// be most of the body, only to read it once.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ToolCall {
    pub(crate) name: String,
    /// The JSON-RPC id, so a rejection answers the right request.
    pub(crate) id: Option<Value>,
}

/// A check applied to each `tools/call` while the request is parsed. The
/// gateway supplies the schema check; `mcp` stays ignorant of where schemas
/// come from, and the arguments never have to leave the parsed message.
pub(crate) trait CallValidator {
    fn validate(&self, tool: &str, arguments: Option<&Value>) -> Result<(), String>;
}

/// Per-call errors for a batch that was partially denied. The allowed calls
/// were forwarded; these responses are merged with the upstream response.
#[derive(Clone, Debug)]
pub(crate) struct BatchDenials {
    pub(crate) responses: Vec<Value>,
    /// Request ids whose calls were forwarded to the upstream. If the upstream
    /// response cannot be merged, these ids still need a local response.
    pub(crate) forwarded_ids: Vec<Value>,
}

/// A request the gateway understood well enough to audit and authorize.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct EvaluatedRequest {
    pub(crate) method: String,
    pub(crate) tool: Option<String>,
    /// True if any message in the request (including a batch) asked for tools.
    pub(crate) wants_tools_list: bool,
    pub(crate) batch: bool,
    pub(crate) protocol_version: Option<String>,
    /// Every `tools/call` in the request, in order. Batches may hold several.
    pub(crate) calls: Vec<ToolCall>,
    /// The message index in the original object or array for each call, so a
    /// partially denied batch can be rebuilt without executing denied calls.
    pub(crate) call_indices: Vec<usize>,
}

/// Parses the request, enforces the tool policy, and returns the method and tool
/// for auditing. Called only when the route has an enforcing policy.
pub(crate) fn evaluate(
    body: &[u8],
    allowed: &AllowedTools,
    validator: Option<&dyn CallValidator>,
) -> Result<EvaluatedRequest, McpError> {
    let messages = parse(body)?;
    // A one-element array is still a batch. The response shape and the header
    // rules depend on the envelope, not on how many messages it carries.
    let batch = is_json_array(body);
    let mut audit_method: Option<String> = None;
    let mut audit_tool: Option<String> = None;
    let mut wants_tools_list = false;
    let mut protocol_version = None;
    let mut calls = Vec::new();
    let mut call_indices = Vec::new();

    for (index, message) in messages.into_iter().enumerate() {
        if message.jsonrpc != "2.0" {
            return Err(McpError::Malformed("jsonrpc must be `2.0`"));
        }

        validate_name("method", &message.method)
            .map_err(|_| McpError::Malformed("invalid method name"))?;

        if protocol_version.is_none() {
            protocol_version = message
                .params
                .as_ref()
                .and_then(|params| params.get("_meta"))
                .and_then(|meta| meta.get("io.modelcontextprotocol/protocolVersion"))
                .and_then(Value::as_str)
                .map(str::to_owned);
        }

        if message.method == "tools/list" {
            wants_tools_list = true;
        }

        if message.method == "tools/call" {
            let tool = message
                .params
                .as_ref()
                .and_then(|params| params.get("name"))
                .and_then(Value::as_str)
                .ok_or(McpError::Malformed("tools/call requires params.name"))?;

            validate_name("tool", tool).map_err(|_| McpError::Malformed("invalid tool name"))?;

            if !allowed.allows(tool) {
                return Err(McpError::Denied {
                    tool: tool.to_owned(),
                    id: message.id.clone(),
                });
            }

            if let Some(validator) = validator
                && let Err(reason) = validator.validate(
                    tool,
                    message
                        .params
                        .as_ref()
                        .and_then(|params| params.get("arguments")),
                )
            {
                return Err(McpError::InvalidArguments {
                    tool: tool.to_owned(),
                    id: message.id.clone(),
                    reason,
                });
            }

            calls.push(ToolCall {
                name: tool.to_owned(),
                id: message.id.clone(),
            });
            call_indices.push(index);

            // Prefer a tool call for audit attribution: a batch may also carry
            // initialize/notifications that would otherwise hide the call.
            if audit_tool.is_none() {
                audit_method = Some("tools/call".to_owned());
                audit_tool = Some(tool.to_owned());
            }
        } else if audit_method.is_none() {
            audit_method = Some(message.method);
        }
    }

    Ok(EvaluatedRequest {
        method: audit_method.ok_or(McpError::Malformed("empty request"))?,
        tool: audit_tool,
        wants_tools_list,
        batch,
        protocol_version,
        calls,
        call_indices,
    })
}

fn parse(body: &[u8]) -> Result<Vec<RpcMessage>, McpError> {
    if body.is_empty() {
        return Err(McpError::Malformed("empty body"));
    }

    // `serde_json::Value` keeps the last duplicate key, while the raw body is
    // forwarded. An upstream that keeps the first key would execute a
    // different tool than the one authorized here, so duplicates are refused.
    if serde_json::from_slice::<NoDuplicateKeys>(body).is_err() {
        return Err(McpError::Malformed("duplicate object key or invalid JSON"));
    }

    if is_json_array(body) {
        let messages: Vec<RpcMessage> =
            serde_json::from_slice(body).map_err(|_| McpError::Malformed("invalid JSON batch"))?;

        if messages.is_empty() || messages.len() > MAX_BATCH {
            return Err(McpError::Malformed("batch size is out of range"));
        }

        Ok(messages)
    } else {
        let message: RpcMessage =
            serde_json::from_slice(body).map_err(|_| McpError::Malformed("invalid JSON"))?;
        Ok(vec![message])
    }
}

/// JSON permits whitespace before the value; the envelope decision must not
/// depend on whether the batch's `[` is the first byte.
fn is_json_array(body: &[u8]) -> bool {
    body.iter()
        .find(|byte| !byte.is_ascii_whitespace())
        .is_some_and(|byte| *byte == b'[')
}

/// Every request id in a message or batch, in order. A batch-wide rejection
/// uses this so the client gets an answer for each request it sent, not only
/// for the call that tripped the policy. Notifications (no id) are omitted:
/// JSON-RPC forbids a response to them.
pub(crate) fn request_ids(body: &[u8]) -> Option<Vec<Value>> {
    let messages = parse(body).ok()?;

    Some(
        messages
            .into_iter()
            .filter_map(|message| message.id)
            .collect(),
    )
}

/// A JSON-RPC error body. Server errors use the reserved implementation band.
pub(crate) fn rpc_error_value(code: i64, id: Option<Value>, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": {
            "code": code,
            "message": message,
        }
    })
}

pub(crate) fn rpc_error_body(code: i64, id: Option<Value>, message: &str) -> Vec<u8> {
    serde_json::to_vec(&rpc_error_value(code, id, message)).unwrap_or_default()
}

/// Removes the `tools/call` messages at the given message indices. Returns
/// `None` when the request would be left empty, which is how a fully denied
/// batch becomes a response without an upstream call.
///
/// Kept messages are forwarded as the caller wrote them. Parsing into
/// `serde_json::Value` and re-serializing would turn a large integer or a
/// high-precision decimal into an `f64`, so the upstream could execute a call
/// with arguments the caller never sent.
pub(crate) fn without_calls(body: &[u8], remove: &HashSet<usize>) -> Option<Vec<u8>> {
    if remove.is_empty() {
        return Some(body.to_vec());
    }

    if !is_json_array(body) {
        let message: Box<RawValue> = serde_json::from_slice(body).ok()?;

        // A single JSON-RPC message is an object. Anything else was already
        // rejected by the policy parser.
        if !message
            .get()
            .trim_start()
            .starts_with('{')
        {
            return None;
        }

        return (!remove.contains(&0)).then(|| body.to_vec());
    }

    let messages: Vec<Box<RawValue>> = serde_json::from_slice(body).ok()?;
    let kept: Vec<&str> = messages
        .iter()
        .enumerate()
        .filter(|(index, _)| !remove.contains(index))
        .map(|(_, message)| message.get())
        .collect();

    if kept.is_empty() {
        return None;
    }

    Some(format!("[{}]", kept.join(",")).into_bytes())
}

/// Appends per-call denials to an upstream JSON-RPC response. JSON-RPC batch
/// responses are unordered by id, so appending is legal; the client matches
/// each error to its request id.
///
/// The upstream's elements are kept as raw JSON for the same reason as
/// [`without_calls`]: re-encoding a response through `serde_json::Value` can
/// change large integers and high-precision decimals before the caller sees
/// them.
pub(crate) fn merge_batch_denials(body: &[u8], denials: &[Value]) -> Option<Vec<u8>> {
    let mut responses: Vec<String> = Vec::new();

    if is_json_array(body) {
        let messages: Vec<Box<RawValue>> = serde_json::from_slice(body).ok()?;
        responses.extend(
            messages
                .iter()
                .map(|message| message.get().to_owned()),
        );
    } else {
        let response: Box<RawValue> = serde_json::from_slice(body).ok()?;

        if !response
            .get()
            .trim_start()
            .starts_with('{')
        {
            return None;
        }

        responses.push(response.get().to_owned());
    }

    for denial in denials {
        responses.push(serde_json::to_string(denial).ok()?);
    }

    Some(format!("[{}]", responses.join(",")).into_bytes())
}

/// A denial the model can render. HTTP 200 is deliberate: a non-2xx response
/// is a transport failure to most MCP clients, not a tool error.
pub(crate) fn denial_body(id: Option<Value>, message: &str) -> Vec<u8> {
    rpc_error_body(-32000, id, message)
}

/// The spec's header/body disagreement error (`-32020`), sent as a 400 with a
/// JSON-RPC body so a compliant client sees a protocol error, not an HTML/proxy
/// envelope.
pub(crate) fn header_mismatch_body(message: &str) -> Vec<u8> {
    rpc_error_body(-32020, None, message)
}

/// Removes tools the caller cannot use from a `tools/list` response. Returns
/// `None` when the caller must not receive the body: an unparseable response or
/// a `tools/list` result that carries no tool array. Discovery and error
/// envelopes pass through unchanged.
///
/// Filtering rewrites the catalogue, but it must not rewrite the upstream's
/// numbers: a schema bound such as `maximum` is data, and `serde_json::Value`
/// would round a large integer or a high-precision decimal. Each tool object is
/// therefore kept as raw JSON; only the envelope and its `result` object are
/// re-serialized so `cacheScope` can be added and `ttlMs` removed.
pub(crate) fn filter_tool_list(body: &[u8], filter: &ToolFilter) -> Option<Vec<u8>> {
    if filter.allowed.is_all() {
        return Some(body.to_vec());
    }

    // Learn before filtering: the shapes belong to the tools that were listed,
    // whether or not this caller may see them, and a filtered list still tells
    // the gateway what a permitted tool requires. Learning only reads strings,
    // so this parse is separate from the byte-preserving rewrite below.
    if let Some(sink) = &filter.schemas
        && let Ok(value) = serde_json::from_slice::<Value>(body)
    {
        schema::learn(&value, &sink.upstream, &sink.cache);
    }

    if is_json_array(body) {
        let messages: Vec<Box<RawValue>> = serde_json::from_slice(body).ok()?;
        let mut found = false;
        let mut filtered = Vec::with_capacity(messages.len());

        for message in &messages {
            let (output, matched) = filter_message(message, filter)?;
            found |= matched;
            filtered.push(output);
        }

        if !found {
            return (!filter.require_tools).then(|| body.to_vec());
        }

        return Some(format!("[{}]", filtered.join(",")).into_bytes());
    }

    let message: Box<RawValue> = serde_json::from_slice(body).ok()?;
    let (output, found) = filter_message(&message, filter)?;

    if !found {
        return (!filter.require_tools).then(|| body.to_vec());
    }

    Some(output.into_bytes())
}

/// Filters one message, returning the bytes to emit and whether it counted as
/// a catalogue. A raw pass-through keeps the upstream's exact bytes.
fn filter_message(message: &RawValue, filter: &ToolFilter) -> Option<(String, bool)> {
    let Ok(mut envelope) = serde_json::from_str::<BTreeMap<String, Box<RawValue>>>(message.get())
    else {
        return Some((message.get().to_owned(), !filter.require_tools));
    };

    // An error envelope for tools/list is a legitimate response; it carries no
    // tool catalogue and must not be replaced with a gateway 502.
    if envelope.contains_key("error") {
        return Some((message.get().to_owned(), true));
    }

    let Some(result_raw) = envelope.get("result") else {
        return Some((message.get().to_owned(), !filter.require_tools));
    };
    let Ok(mut result) = serde_json::from_str::<BTreeMap<String, Box<RawValue>>>(result_raw.get())
    else {
        return Some((message.get().to_owned(), !filter.require_tools));
    };
    let Some(tools_raw) = result.get("tools") else {
        return Some((message.get().to_owned(), !filter.require_tools));
    };
    let Ok(tools) = serde_json::from_str::<Vec<Box<RawValue>>>(tools_raw.get()) else {
        return Some((message.get().to_owned(), !filter.require_tools));
    };

    let kept: Vec<&str> = tools
        .iter()
        .filter(|tool| tool_name(tool).is_some_and(|name| filter.allowed.allows(&name)))
        .map(|tool| tool.get())
        .collect();

    let cache_scope = RawValue::from_string("\"private\"".to_owned()).ok()?;
    result.insert(
        "tools".to_owned(),
        RawValue::from_string(format!("[{}]", kept.join(","))).ok()?,
    );
    // A filtered list is a per-user authorization artifact. Never let a shared
    // cache reuse it, and drop the now-wrong freshness hint.
    result.insert("cacheScope".to_owned(), cache_scope);
    result.remove("ttlMs");

    let result = RawValue::from_string(serde_json::to_string(&result).ok()?).ok()?;
    envelope.insert("result".to_owned(), result);

    Some((serde_json::to_string(&envelope).ok()?, true))
}

/// Reads just the tool name, without re-encoding the tool object.
fn tool_name(tool: &RawValue) -> Option<String> {
    #[derive(Deserialize)]
    struct ToolName {
        #[serde(default)]
        name: Option<String>,
    }

    serde_json::from_str::<ToolName>(tool.get())
        .ok()?
        .name
}

/// A validation-only deserializer that rejects repeated object keys at any
/// depth. JSON-RPC bodies are small; a second parse is cheaper than a parser
/// differential between the gateway and the upstream.
struct NoDuplicateKeys;

impl<'de> Deserialize<'de> for NoDuplicateKeys {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(NoDuplicateKeys)?;
        Ok(NoDuplicateKeys)
    }
}

impl<'de> Visitor<'de> for NoDuplicateKeys {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_string<E>(self, _value: String) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while sequence
            .next_element::<NoDuplicateKeys>()?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut seen = HashSet::new();

        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(de::Error::custom("duplicate object key"));
            }

            map.next_value::<NoDuplicateKeys>()?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roles(roles: &[&str]) -> HashSet<String> {
        roles
            .iter()
            .map(|role| (*role).to_owned())
            .collect()
    }

    fn policy(mode: ToolMode, grants: &[(&str, &[&str])]) -> ToolPolicy {
        ToolPolicy {
            mode,
            roles: grants
                .iter()
                .map(|(role, tools)| {
                    (
                        (*role).to_owned(),
                        tools
                            .iter()
                            .map(|tool| (*tool).to_owned())
                            .collect(),
                    )
                })
                .collect(),
            sequence: None,
        }
    }

    fn call(tool: &str) -> Vec<u8> {
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": tool, "arguments": {} }
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn off_mode_does_not_inspect_the_body() {
        let policy = policy(ToolMode::Off, &[]);
        assert!(!policy.is_enforcing());
        assert!(matches!(
            policy.allowed_tools(&roles(&[])),
            AllowedTools::All
        ));
    }

    #[test]
    fn allow_list_grants_only_listed_tools() {
        let policy = policy(
            ToolMode::AllowList,
            &[("support", &["search_tickets"]), ("admin", &["*"])],
        );
        policy.validate().expect("valid policy");

        let allowed = policy.allowed_tools(&roles(&["support"]));
        assert!(allowed.allows("search_tickets"));
        assert!(!allowed.allows("delete_ticket"));

        let admin = policy.allowed_tools(&roles(&["admin"]));
        assert!(matches!(admin, AllowedTools::All));
    }

    #[test]
    fn an_unknown_role_gets_nothing() {
        let policy = policy(ToolMode::AllowList, &[("support", &["search"])]);
        let allowed = policy.allowed_tools(&roles(&["contractor"]));

        assert!(!allowed.allows("search"));
    }

    #[test]
    fn wildcard_role_applies_to_everyone() {
        let policy = policy(ToolMode::AllowList, &[("*", &["search"])]);
        let allowed = policy.allowed_tools(&roles(&[]));

        assert!(allowed.allows("search"));
    }

    #[test]
    fn denies_an_unlisted_tool() {
        let policy = policy(ToolMode::AllowList, &[("support", &["search"])]);
        let allowed = policy.allowed_tools(&roles(&["support"]));

        let error = evaluate(&call("delete_ticket"), &allowed, None).expect_err("denied");
        assert_eq!(
            error,
            McpError::Denied {
                tool: "delete_ticket".to_owned(),
                id: Some(json!(7)),
            }
        );
    }

    #[test]
    fn allows_a_listed_tool() {
        let policy = policy(ToolMode::AllowList, &[("support", &["search"])]);
        let allowed = policy.allowed_tools(&roles(&["support"]));

        let evaluated = evaluate(&call("search"), &allowed, None).expect("allowed");
        assert_eq!(evaluated.tool.as_deref(), Some("search"));
        assert_eq!(evaluated.method, "tools/call");
    }

    #[test]
    fn rejects_malformed_and_oversized_batches() {
        let allowed = AllowedTools::All;

        assert!(matches!(
            evaluate(b"not json", &allowed, None),
            Err(McpError::Malformed(_))
        ));
        assert!(matches!(
            evaluate(b"[]", &allowed, None),
            Err(McpError::Malformed(_))
        ));

        let batch = serde_json::to_vec(
            &(0..=MAX_BATCH)
                .map(|id| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "method": "tools/list"
                    })
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();

        assert!(matches!(
            evaluate(&batch, &allowed, None),
            Err(McpError::Malformed("batch size is out of range"))
        ));
    }

    #[test]
    fn rejects_duplicate_object_keys_at_any_depth() {
        let body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","name":"delete"}}"#;

        assert!(matches!(
            evaluate(body, &AllowedTools::All, None),
            Err(McpError::Malformed(_))
        ));
    }

    #[test]
    fn a_one_element_array_is_still_a_batch() {
        let body = br#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]"#;

        let evaluated = evaluate(body, &AllowedTools::All, None).expect("evaluate");

        assert!(evaluated.batch, "the envelope decides, not the item count");
        assert_eq!(request_ids(body), Some(vec![json!(1)]));
    }

    #[test]
    fn a_batch_may_have_leading_whitespace() {
        let body = b"  [{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}]";

        let evaluated = evaluate(body, &AllowedTools::All, None).expect("evaluate");

        assert!(evaluated.batch);
        assert_eq!(request_ids(body), Some(vec![json!(1)]));
    }

    #[test]
    fn enforces_every_call_in_a_batch() {
        let policy = policy(ToolMode::AllowList, &[("support", &["search"])]);
        let allowed = policy.allowed_tools(&roles(&["support"]));

        let batch = json!([
            {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search"}},
            {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete"}}
        ])
        .to_string()
        .into_bytes();

        assert!(matches!(
            evaluate(&batch, &allowed, None),
            Err(McpError::Denied { tool, .. }) if tool == "delete"
        ));
    }

    #[test]
    fn filters_tools_from_a_list_response() {
        let allowed = AllowedTools::Set(HashSet::from(["search".to_owned()]));
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [
                    {"name": "search", "description": "ok"},
                    {"name": "delete", "description": "no"}
                ],
                "nextCursor": "abc"
            }
        })
        .to_string()
        .into_bytes();

        let filter = ToolFilter {
            allowed: std::sync::Arc::new(allowed),
            require_tools: true,
            schemas: None,
        };
        let filtered = filter_tool_list(&body, &filter).expect("filtered");
        let value: Value = serde_json::from_slice(&filtered).unwrap();
        let tools = value["result"]["tools"]
            .as_array()
            .unwrap();

        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "search");
        assert_eq!(value["result"]["nextCursor"], "abc");
        assert_eq!(value["result"]["cacheScope"], "private");
        assert!(value["result"].get("ttlMs").is_none());
    }

    #[test]
    fn filtering_preserves_tool_schema_numbers_exactly() {
        let filter = ToolFilter {
            allowed: std::sync::Arc::new(AllowedTools::Set(HashSet::from(["search".to_owned()]))),
            require_tools: true,
            schemas: None,
        };
        let body = br#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search","inputSchema":{"type":"object","properties":{"limit":{"maximum":123456789012345678901234567890,"multipleOf":0.1000000000000000055511151231257827}}}},{"name":"delete","inputSchema":{}}],"nextCursor":"abc"}}"#;

        let filtered = filter_tool_list(body, &filter).expect("filtered");
        let text = std::str::from_utf8(&filtered).expect("utf8");

        assert!(text.contains("123456789012345678901234567890"));
        assert!(text.contains("0.1000000000000000055511151231257827"));
        assert!(!text.contains("\"delete\""));
        assert!(text.contains("\"cacheScope\":\"private\""));

        let value: Value = serde_json::from_slice(&filtered).expect("valid JSON");
        assert_eq!(value["result"]["nextCursor"], "abc");
    }

    #[test]
    fn discovery_and_error_envelopes_pass_through() {
        let filter = ToolFilter {
            allowed: std::sync::Arc::new(AllowedTools::Set(HashSet::from(["search".to_owned()]))),
            require_tools: false,
            schemas: None,
        };
        let discover = br#"{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2026-07-28"],"capabilities":{}}}"#;
        assert!(filter_tool_list(discover, &filter).is_some());

        let error = br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"unknown"}}"#;
        assert!(filter_tool_list(error, &filter).is_some());
    }

    #[test]
    fn a_batch_filters_every_tool_list_element() {
        let filter = ToolFilter {
            allowed: std::sync::Arc::new(AllowedTools::Set(HashSet::from(["search".to_owned()]))),
            require_tools: true,
            schemas: None,
        };
        let body = json!([
            {"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search"},{"name":"delete"}]}},
            {"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"delete"}]}}
        ])
        .to_string()
        .into_bytes();

        let filtered = filter_tool_list(&body, &filter).expect("filtered");
        let value: Value = serde_json::from_slice(&filtered).unwrap();
        let responses = value.as_array().unwrap();

        assert_eq!(
            responses[0]["result"]["tools"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            responses[1]["result"]["tools"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn leaves_unknown_response_shapes_alone() {
        let filter = ToolFilter {
            allowed: std::sync::Arc::new(AllowedTools::Set(HashSet::new())),
            require_tools: true,
            schemas: None,
        };
        assert!(filter_tool_list(b"not json", &filter).is_none());
        assert!(filter_tool_list(br#"{"result":{"content":[]}}"#, &filter).is_none());
    }

    #[test]
    fn validates_names_and_empty_allow_lists() {
        let empty = ToolPolicy {
            mode: ToolMode::AllowList,
            roles: HashMap::new(),
            sequence: None,
        };
        assert!(empty.validate().is_err());

        let bad = policy(ToolMode::AllowList, &[("support", &["bad\nname"])]);
        assert!(bad.validate().is_err());
    }

    #[test]
    fn denial_is_a_json_rpc_error() {
        let body = denial_body(Some(json!(7)), "not permitted");
        let value: Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(value["jsonrpc"], "2.0");
        assert_eq!(value["id"], 7);
        assert_eq!(value["error"]["code"], -32000);
    }

    #[test]
    fn a_sequence_policy_is_optional_and_absent_from_the_old_json_shape() {
        let policy = policy(ToolMode::AllowList, &[("support", &["search"])]);
        let value = serde_json::to_value(&policy).expect("json");

        assert!(
            value.get("sequence").is_none(),
            "a route without a sequence block must serialize exactly as before"
        );

        let parsed: ToolPolicy =
            serde_json::from_value(json!({"mode":"allow_list","roles":{"support":["search"]}}))
                .expect("old policy shape");
        assert!(parsed.sequence.is_none());
    }

    #[test]
    fn a_sequence_policy_requires_allow_list() {
        let mut policy = policy(ToolMode::Off, &[]);
        policy.sequence = Some(SequencePolicy::default());

        assert!(policy.validate().is_err());

        policy.mode = ToolMode::AllowList;
        policy
            .roles
            .insert("support".to_owned(), vec!["search".to_owned()]);
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn sequence_patterns_are_exact_or_a_trailing_star() {
        assert!(tool_pattern_matches("export_*", "export_data"));
        assert!(tool_pattern_matches("export_*", "export_"));
        assert!(!tool_pattern_matches("export_*", "pre_export_data"));
        assert!(tool_pattern_matches("search", "search"));
        assert!(!tool_pattern_matches("search", "search_all"));
        assert!(tool_pattern_matches("*", "anything"));

        let mut policy = SequencePolicy::default();
        policy.deny_after.push(DenyAfter {
            tool: "ex*port".to_owned(),
            then: vec!["outbound".to_owned()],
        });
        assert!(policy.validate().is_err());

        policy.deny_after[0].tool = "export_*".to_owned();
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn sequence_costs_and_limits_are_bounded() {
        let mut policy = SequencePolicy {
            max_calls: Some(i64::MAX as u64 + 1),
            ..SequencePolicy::default()
        };
        assert!(policy.validate().is_err());

        policy.max_calls = Some(40);
        policy
            .unit_cost_micros
            .insert("search".to_owned(), 250);
        policy
            .unit_cost_micros
            .insert("*".to_owned(), 1);
        policy.validate().expect("valid policy");

        assert_eq!(policy.cost_for("search"), 250);
        assert_eq!(policy.cost_for("other"), 1);
    }

    #[test]
    fn the_distinct_tool_ceiling_and_cost_keys_are_bounded() {
        let mut policy = SequencePolicy {
            max_distinct_tools: Some(MAX_DISTINCT_TOOLS + 1),
            ..SequencePolicy::default()
        };
        assert!(policy.validate().is_err());

        policy.max_distinct_tools = Some(MAX_DISTINCT_TOOLS);
        policy
            .unit_cost_micros
            .insert("export_*".to_owned(), 1);
        assert!(policy.validate().is_err());

        policy.unit_cost_micros.clear();
        policy
            .unit_cost_micros
            .insert("export_data".to_owned(), 1);
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn a_batch_can_be_rebuilt_without_denied_calls() {
        let body = json!([
            {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a"}},
            {"jsonrpc":"2.0","id":2,"method":"tools/list"},
            {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"b"}}
        ])
        .to_string()
        .into_bytes();

        let rebuilt = without_calls(&body, &HashSet::from([2])).expect("rebuilt");
        let value: Value = serde_json::from_slice(&rebuilt).unwrap();
        let messages = value.as_array().unwrap();

        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0]["id"], 1);
        assert_eq!(messages[1]["id"], 2);
        assert_eq!(
            without_calls(&body, &HashSet::from([0, 2])).map(|body| body.len()),
            Some(
                serde_json::to_vec(&json!([{"jsonrpc":"2.0","id":2,"method":"tools/list"}]))
                    .unwrap()
                    .len()
            )
        );
        assert!(without_calls(&body, &HashSet::from([0, 1, 2])).is_none());
    }

    #[test]
    fn a_rebuilt_batch_preserves_the_forwarded_calls_exactly() {
        // `serde_json::Value` stores these as f64 and would round them; the
        // upstream must receive the caller's literal arguments.
        let body = br#"[
            {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"transfer","arguments":{"account":123456789012345678901234567890,"amount":0.1000000000000000055511151231257827}}},
            {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"denied"}}
        ]"#;

        let rebuilt = without_calls(body, &HashSet::from([1])).expect("rebuilt");
        let text = std::str::from_utf8(&rebuilt).expect("utf8");

        assert!(text.contains("123456789012345678901234567890"));
        assert!(text.contains("0.1000000000000000055511151231257827"));
        assert!(
            !text.contains("\"denied\""),
            "the denied call was forwarded"
        );

        let messages: Vec<Value> = serde_json::from_str(text).expect("valid JSON");
        assert_eq!(messages.len(), 1);
    }

    #[test]
    fn batch_denials_are_appended_to_the_upstream_response() {
        let upstream = json!([
            {"jsonrpc":"2.0","id":1,"result":{"ok":true}}
        ])
        .to_string()
        .into_bytes();
        let denials = vec![rpc_error_value(-32000, Some(json!(3)), "denied")];

        let merged = merge_batch_denials(&upstream, &denials).expect("merged");
        let value: Value = serde_json::from_slice(&merged).unwrap();
        let responses = value.as_array().unwrap();

        assert_eq!(responses.len(), 2);
        assert_eq!(responses[1]["id"], 3);
        assert_eq!(responses[1]["error"]["code"], -32000);
    }

    #[test]
    fn merging_denials_preserves_the_upstream_numbers_exactly() {
        let upstream = br#"[{"jsonrpc":"2.0","id":1,"result":{"big":123456789012345678901234567890,"ratio":0.1000000000000000055511151231257827}}]"#;
        let denials = vec![rpc_error_value(-32000, Some(json!(2)), "denied")];

        let merged = merge_batch_denials(upstream, &denials).expect("merged");
        let text = std::str::from_utf8(&merged).expect("utf8");

        assert!(text.contains("123456789012345678901234567890"));
        assert!(text.contains("0.1000000000000000055511151231257827"));
    }

    #[test]
    fn the_removed_sequence_fields_are_rejected() {
        let valid: SequencePolicy = serde_json::from_value(json!({
            "max_calls": 10,
            "max_distinct_tools": 2,
            "deny_after": [{"tool": "export_*", "then": ["outbound_*"]}],
            "unit_cost_micros": {"search": 1}
        }))
        .expect("the reduced policy shape");

        assert_eq!(valid.max_calls, Some(10));
        assert_eq!(valid.max_distinct_tools, Some(2));

        assert!(
            serde_json::from_value::<SequencePolicy>(json!({"window": "run"})).is_err(),
            "the run is the only scope; a redundant window field must not parse"
        );
        assert!(
            serde_json::from_value::<SequencePolicy>(json!({"max_units": 10})).is_err(),
            "the separate unit cap is folded into max_calls by migration"
        );
    }
}
