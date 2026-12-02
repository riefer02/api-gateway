mod admin;
mod app;
mod audit;
mod auth;
mod canonical;
mod config;
mod db;
mod error;
mod evidence;
mod ledger;
mod limits;
mod mcp;
mod metric_names;
mod net;
mod observability;
mod proxy;
mod request_context;
mod retry;
mod routes;
mod routing;
mod serve;
mod state;

#[cfg(test)]
mod testing;

use std::process::ExitCode;

use clap::Parser;

use crate::admin::cli::{Cli, Command};

#[tokio::main]
async fn main() -> ExitCode {
    // Local development convenience; real deployments inject the environment.
    dotenvy::dotenv().ok();

    let command = Cli::parse().command;

    let outcome = match command {
        Command::Serve(args) => serve::run(args).await,
        Command::Admin(args) => admin::cli::run(args).await,
        Command::Healthcheck => admin::cli::healthcheck().await,
        Command::Prestop { seconds } => {
            tokio::time::sleep(std::time::Duration::from_secs(seconds)).await;

            Ok(())
        }
    };

    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
