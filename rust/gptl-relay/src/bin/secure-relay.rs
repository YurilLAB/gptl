//! GPTL relay with admission controls for anonymous TCP peers.
//!
//! Account authentication, sessions and API keys are library functions.
//! They are never a substitute for the relay's network admission policy.

use clap::Parser;
use gptl_relay::{load_config, RelayError, RelayServer, ServerConfig};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(version, about = "Run a GPTL relay with TCP admission controls")]
struct Arguments {
    /// Read this TOML file instead of GPTL_RELAY_CONFIG or the default paths.
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> ExitCode {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(filter)
        .init();

    match run(Arguments::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("secure-relay: {e}");
            ExitCode::FAILURE
        }
    }
}

// Register both signals before the listener can report readiness.
#[cfg(unix)]
fn shutdown_signal() -> std::io::Result<impl std::future::Future<Output = std::io::Result<()>>> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! {
            event = interrupt.recv() => event,
            event = terminate.recv() => event,
        }
        .ok_or_else(|| std::io::Error::other("Shutdown signal stream closed"))
    })
}

async fn run(args: Arguments) -> gptl_relay::Result<()> {
    let config = match args.config {
        Some(path) => ServerConfig::from_file_with_env(path)?,
        None => load_config()?,
    };
    let server = RelayServer::from_config(&config).await?;
    let signal_error = |e| RelayError::Internal(format!("Cannot monitor shutdown signal: {e}"));
    #[cfg(unix)]
    let signal = shutdown_signal().map_err(signal_error)?;
    #[cfg(not(unix))]
    let signal = tokio::signal::ctrl_c();
    let started = server.start();
    tokio::pin!(started);
    tokio::select! {
        biased;
        result = &mut started => result,
        received = signal => {
            let (result, shutdown) = tokio::join!(started, server.shutdown());
            shutdown?;
            result?;
            received.map_err(signal_error)
        }
    }
}
