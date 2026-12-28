//! The program `modelcell`: starts a model server in its cell, and checks
//! that the cell holds on this computer.

mod check;
mod proxy;
mod run;
mod text;

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use modelcell::Gpu;

/// Runs a local AI model server in a cell: no network, no files but the
/// model, no new processes.
#[derive(Debug, Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start a program in a cell.
    ///
    /// Example: modelcell run --read model.gguf --listen 127.0.0.1:8080 --
    /// llama-server --model model.gguf --host {socket}
    Run(RunArgs),
    /// Try to break out of a cell on this computer, and show what happened.
    Check,
    /// The program's own second step: confine itself, then become PROGRAM.
    #[command(name = "__enter", hide = true)]
    Enter(EnterArgs),
    /// The program's own second step of `check`.
    #[command(name = "__attempt", hide = true)]
    Attempt(check::AttemptArgs),
}

#[derive(Debug, clap::Args)]
struct RunArgs {
    /// A file or folder the program may read. Repeat it for more.
    #[arg(long, value_name = "PATH")]
    read: Vec<PathBuf>,
    /// Which graphics card the program may use.
    #[arg(long, value_enum, default_value_t = GpuArg::None)]
    gpu: GpuArg,
    /// Answer at this address of this computer, and pass everything on to
    /// the program's socket. Only a loopback address is accepted.
    #[arg(long, value_name = "ADDRESS:PORT", value_parser = loopback)]
    listen: Option<SocketAddr>,
    /// An environment variable for the program, which otherwise gets none.
    #[arg(long = "env", value_name = "NAME=VALUE", value_parser = variable)]
    env: Vec<(String, String)>,
    /// The program and its arguments. {socket} becomes the path of the
    /// socket that the program must listen on.
    #[arg(last = true, required = true, value_name = "PROGRAM")]
    program: Vec<OsString>,
}

#[derive(Debug, clap::Args)]
struct EnterArgs {
    /// The process that started this one, whose end is its end.
    #[arg(long)]
    parent: u32,
    #[arg(long)]
    list: Option<PathBuf>,
    #[arg(long)]
    read: Vec<PathBuf>,
    #[arg(long, value_enum, default_value_t = GpuArg::None)]
    gpu: GpuArg,
    #[arg(long)]
    socket_dir: Option<PathBuf>,
    #[arg(last = true, required = true)]
    program: Vec<OsString>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum GpuArg {
    /// No card.
    None,
    /// NVIDIA through CUDA.
    Nvidia,
    /// Any card through Vulkan's render nodes.
    Render,
}

impl From<GpuArg> for Gpu {
    fn from(arg: GpuArg) -> Self {
        match arg {
            GpuArg::None => Self::None,
            GpuArg::Nvidia => Self::Nvidia,
            GpuArg::Render => Self::Render,
        }
    }
}

fn loopback(value: &str) -> Result<SocketAddr, String> {
    let address: SocketAddr = value
        .parse()
        .map_err(|_| "write an address and a port, such as 127.0.0.1:8080".to_owned())?;
    if address.ip().is_loopback() {
        Ok(address)
    } else {
        Err("only this computer's own address is accepted, such as 127.0.0.1".to_owned())
    }
}

fn variable(value: &str) -> Result<(String, String), String> {
    match value.split_once('=') {
        Some((name, value)) if !name.is_empty() => Ok((name.to_owned(), value.to_owned())),
        _ => Err("write NAME=VALUE".to_owned()),
    }
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Run(args) => run::run(&args),
        Command::Check => check::check(),
        Command::Enter(args) => Err(run::enter(&args)),
        Command::Attempt(args) => check::attempt(&args),
    };
    result.unwrap_or_else(|message| {
        eprintln!("modelcell: {}", text::printable(&message));
        ExitCode::from(125)
    })
}
