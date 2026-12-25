use std::error::Error;
use std::sync::OnceLock;
use std::time::Duration;

use opentelemetry::global;
use opentelemetry::trace::TracerProvider;
use opentelemetry_otlp::{Protocol, WithExportConfig};
use opentelemetry_sdk::trace::SdkTracerProvider;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

static TRACER_PROVIDER: OnceLock<SdkTracerProvider> = OnceLock::new();

pub fn init() -> Result<(), Box<dyn Error>> {
    if std::env::var_os("OTEL_EXPORTER_OTLP_ENDPOINT").is_some() {
        let exporter = opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_protocol(Protocol::HttpBinary)
            .build()?;

        let provider = SdkTracerProvider::builder()
            .with_batch_exporter(exporter)
            .build();

        let telemetry_layer =
            tracing_opentelemetry::layer().with_tracer(provider.tracer("sentinella"));

        // The level `fmt()` defaults to below; without it every dependency's TRACE events are kept.
        tracing_subscriber::registry()
            .with(LevelFilter::INFO)
            .with(tracing_subscriber::fmt::layer())
            .with(telemetry_layer)
            .try_init()
            .map_err(|error| std::io::Error::other(error.to_string()))?;

        global::set_tracer_provider(provider.clone());

        TRACER_PROVIDER
            .set(provider)
            .map_err(|_| std::io::Error::other("telemetry already initialized"))?;
    } else {
        tracing_subscriber::fmt()
            .try_init()
            .map_err(|error| std::io::Error::other(error.to_string()))?;
    }

    Ok(())
}

/// Flushes and shuts down the OTLP tracer provider, if configured.
pub fn shutdown() -> Result<(), Box<dyn Error>> {
    if let Some(provider) = TRACER_PROVIDER.get() {
        provider.force_flush()?;
        provider.shutdown_with_timeout(Duration::from_secs(5))?;
    }

    Ok(())
}
