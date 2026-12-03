//! Operator CLI for Turnkey enclave releases and dynamic signed release policies.

mod cli;
mod config;
mod deploy;
mod policy;
mod tools;

use std::path::Path;

use anyhow::{Context, Result};
use clap::Parser;
use spr_decryption_wire::protocol::Network;

use crate::cli::{Cli, Command, PolicyCommand};
use crate::config::with_release_context;

fn dispatch(command: Command) -> Result<()> {
    command.validate()?;
    match command {
        Command::Policy {
            action: PolicyCommand::Sign(args),
        } => policy::sign_command(&args),
        Command::Policy {
            action: PolicyCommand::Assemble(args),
        } => policy::assemble_command(&args),
        Command::Policy {
            action: PolicyCommand::Verify(args),
        } => policy::verify_command(&args),
        Command::Policy {
            action: PolicyCommand::Propose(args),
        } => with_release_context(args.network, |ctx| ctx.policy_propose(&args)),
        Command::Stage(args) => with_release_context(args.network, |ctx| ctx.stage(&args)),
        Command::Review(args) => with_release_context(args.network, |ctx| ctx.review(&args)),
        Command::Promote(args) => with_release_context(args.network, |ctx| ctx.promote(&args)),
        Command::Rollback(args) => with_release_context(args.network, |ctx| ctx.rollback(&args)),
        Command::Devnet(args) => {
            with_release_context(Network::Devnet, |ctx| ctx.devnet_promote(&args))
        }
    }
}

fn main() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("missing workspace root")?;
    let mut cli = Cli::parse();
    cli.command.absolutize_paths()?;
    std::env::set_current_dir(root)?;
    dispatch(cli.command)
}

#[cfg(test)]
#[path = "../tests/harness.rs"]
mod tests;
