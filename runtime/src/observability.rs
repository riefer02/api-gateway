//! Logging and optional OTLP tracing.
//!
//! Mirrors the gateway's pattern: logs are always JSON; OTLP is enabled only
//! when `OTEL_EXPORTER_OTLP_ENDPOINT` is set. A runtime job span is parented to
//! the admission trace stored on the job, so the connector's work joins the
//! gateway span instead of starting an unrelated trace.

use opentelemetry::{
    Context, KeyValue,
    trace::{
        SpanContext, SpanId, TraceContextExt as _, TraceFlags, TraceId, TraceState,
        TracerProvider as _,
    },
};
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::{
    Resource,
    trace::{Sampler, SdkTracerProvider},
};
use tracing_opentelemetry::OpenTelemetrySpanExt as _;
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

use crate::domain::Job;

/// Owns the tracer provider so it can be flushed before exit.
pub struct TelemetryGuard {
    provider: Option<SdkTracerProvider>,
}

impl TelemetryGuard {
    pub fn shutdown(self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        match self.provider {
            Some(provider) => Ok(provider.shutdown()?),
            None => Ok(()),
        }
    }
}

pub fn init(
    endpoint: Option<&str>,
    environment: &str,
) -> Result<TelemetryGuard, Box<dyn std::error::Error + Send + Sync>> {
    let Some(endpoint) = endpoint else {
        tracing_subscriber::registry()
            .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
            .with(tracing_subscriber::fmt::layer().json())
            .try_init()?;
        tracing::info!("OTLP export disabled; logs only");
        return Ok(TelemetryGuard { provider: None });
    };

    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_tonic()
        .with_endpoint(endpoint)
        .build()?;

    let provider = SdkTracerProvider::builder()
        // Carry the gateway's sampling decision; do not sample a new trace here.
        .with_sampler(Sampler::ParentBased(Box::new(Sampler::AlwaysOn)))
        .with_resource(
            Resource::builder()
                .with_service_name("api-runtime")
                .with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")))
                .with_attribute(KeyValue::new(
                    "deployment.environment.name",
                    environment.to_owned(),
                ))
                .build(),
        )
        .with_batch_exporter(exporter)
        .build();

    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(tracing_subscriber::fmt::layer().json())
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("api-runtime")))
        .try_init()?;

    opentelemetry::global::set_text_map_propagator(
        opentelemetry_sdk::propagation::TraceContextPropagator::new(),
    );

    tracing::info!(%endpoint, "OTLP tracing enabled");
    Ok(TelemetryGuard {
        provider: Some(provider),
    })
}

/// The job span. The stored admission context becomes its remote parent.
pub fn job_span(job: &Job) -> tracing::Span {
    let span = tracing::info_span!(
        "runtime.job",
        job_id = %job.id,
        tenant_id = %job.tenant_id,
        attempt = job.attempts,
    );

    if let Some(parent) = remote_parent(job)
        && let Err(error) = span.set_parent(parent)
    {
        tracing::debug!(?error, "could not attach the admission trace context");
    }

    span
}

fn remote_parent(job: &Job) -> Option<Context> {
    let trace_id = TraceId::from_hex(job.parent_trace_id.as_deref()?).ok()?;
    let span_id = SpanId::from_hex(job.parent_span_id.as_deref()?).ok()?;
    let flags = TraceFlags::new(job.parent_trace_flags.unwrap_or(0));

    Some(Context::new().with_remote_span_context(SpanContext::new(
        trace_id,
        span_id,
        flags,
        true,
        TraceState::default(),
    )))
}
