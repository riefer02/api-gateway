use opentelemetry::{KeyValue, trace::TracerProvider as _};
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::{
    Resource,
    trace::{Sampler, SdkTracerProvider},
};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

use crate::config::{LogFormat, TelemetryConfig, TraceSampler};

/// Owns the tracer provider so it can be flushed before the process exits.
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
    config: &TelemetryConfig,
    environment: &str,
) -> Result<TelemetryGuard, Box<dyn std::error::Error + Send + Sync>> {
    let filter = EnvFilter::try_new(&config.log_level)?;

    let Some(endpoint) = config.otlp_endpoint.as_deref() else {
        match config.log_format {
            LogFormat::Text => tracing_subscriber::registry()
                .with(filter)
                .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
                .try_init()?,
            LogFormat::Json => tracing_subscriber::registry()
                .with(filter)
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_writer(std::io::stderr)
                        .json(),
                )
                .try_init()?,
        }

        tracing::info!(
            format = config.log_format.as_str(),
            "OTLP export disabled; logs only"
        );

        return Ok(TelemetryGuard { provider: None });
    };

    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_tonic()
        .with_endpoint(endpoint)
        .build()?;

    let provider = SdkTracerProvider::builder()
        .with_sampler(sampler(config.sampler))
        .with_resource(
            Resource::builder()
                .with_service_name("api-gateway")
                .with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")))
                .with_attribute(KeyValue::new(
                    "deployment.environment.name",
                    environment.to_owned(),
                ))
                .build(),
        )
        .with_batch_exporter(exporter)
        .build();

    match config.log_format {
        LogFormat::Text => tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("api-gateway")))
            .try_init()?,
        LogFormat::Json => tracing_subscriber::registry()
            .with(filter)
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(std::io::stderr)
                    .json(),
            )
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("api-gateway")))
            .try_init()?,
    }

    opentelemetry::global::set_text_map_propagator(
        opentelemetry_sdk::propagation::TraceContextPropagator::new(),
    );

    tracing::info!(
        %endpoint,
        sampler = config.sampler.as_str(),
        format = config.log_format.as_str(),
        "OTLP tracing enabled"
    );

    Ok(TelemetryGuard {
        provider: Some(provider),
    })
}

fn sampler(sampler: TraceSampler) -> Sampler {
    match sampler {
        TraceSampler::AlwaysOn => Sampler::AlwaysOn,
        TraceSampler::AlwaysOff => Sampler::AlwaysOff,
        TraceSampler::ParentBasedAlwaysOn => Sampler::ParentBased(Box::new(Sampler::AlwaysOn)),
        TraceSampler::TraceIdRatio(probability) => Sampler::TraceIdRatioBased(probability),
        TraceSampler::ParentBasedTraceIdRatio(probability) => {
            Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(probability)))
        }
    }
}
