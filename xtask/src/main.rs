//! Operator CLI for Turnkey enclave releases and the pinned network trust.

mod cli;
mod config;
mod deploy;
mod tools;

use std::path::Path;

use anyhow::{Context, Result};
use clap::Parser;
use spr_decryption_wire::protocol::Network;

use crate::cli::{Cli, Command};
use crate::config::with_release_context;

fn dispatch(command: Command) -> Result<()> {
    command.validate()?;
    match command {
        Command::Stage(args) => with_release_context(args.network, |ctx| ctx.stage(&args)),
        Command::Review(args) => with_release_context(args.network, |ctx| ctx.review(&args)),
        Command::Promote(args) => with_release_context(args.network, |ctx| ctx.promote(&args)),
        Command::Rollback(args) => with_release_context(args.network, |ctx| ctx.rollback(&args)),
        Command::Devnet(args) => {
            with_release_context(Network::Devnet, |ctx| ctx.devnet_promote(&args))
        }
        Command::Trust(args) => with_release_context(args.network, |ctx| ctx.trust(&args)),
    }
}

fn main() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("missing workspace root")?;
    let cli = Cli::parse();
    std::env::set_current_dir(root)?;
    dispatch(cli.command)
}

#[cfg(test)]
#[path = "../tests/harness.rs"]
mod tests;
