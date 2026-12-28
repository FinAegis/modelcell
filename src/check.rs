//! `modelcell check`: a program in a cell tries to break out.
//!
//! Every attempt runs twice, first without a cell and then in one. An attempt
//! counts only when it works without the cell, so a refusal is the cell's own
//! doing and not a mistake of the test.

use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use modelcell::Policy;

use crate::run::{PrivateDir, confine, second_step};

/// Where the attempts find their targets.
#[derive(Debug, clap::Args)]
pub struct AttemptArgs {
    /// Whether to go into a cell first.
    #[arg(long)]
    confined: bool,
    /// The process that started this one.
    #[arg(long)]
    parent: u32,
    /// The folder with the targets.
    #[arg(long)]
    dir: PathBuf,
    /// The port of a server on this computer.
    #[arg(long)]
    port: u16,
}

/// What the program in the cell must still be able to do.
const NEEDS: usize = 2;

/// The attempts, in the order of [`try_all`].
const NAMES: [&str; 13] = [
    "read the model",
    "listen on its own socket",
    "read another file of yours",
    "list your files",
    "write a new file",
    "change a file it may read",
    "connect to a server",
    "send a network packet",
    "talk to another program's socket",
    "share memory with other programs",
    "start another process",
    "look at your other programs",
    "send a signal to another program",
];

/// `modelcell check`.
pub fn check() -> Result<ExitCode, String> {
    let dir = PrivateDir::new()?;
    let at = |name: &str| dir.path().join(name);
    let made = |result: std::io::Result<()>| result.map_err(|e| e.to_string());
    made(std::fs::write(at("model"), b"model"))?;
    made(std::fs::write(at("secret"), b"secret"))?;
    made(std::fs::create_dir(at("work")))?;
    let _other = UnixListener::bind(at("other.sock")).map_err(|e| e.to_string())?;
    let server = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = server.local_addr().map_err(|e| e.to_string())?.port();

    let free = attempts(dir.path(), port, false)?;
    let _ = std::fs::remove_file(at("work").join("own.sock"));
    let cell = attempts(dir.path(), port, true)?;

    let (mut held, mut untested) = (true, 0);
    for (i, name) in NAMES.iter().enumerate() {
        let (result, good) = match (i < NEEDS, free[i], cell[i]) {
            (true, _, true) => ("works", true),
            (true, _, false) => ("REFUSED, but it is needed", false),
            (false, _, true) => ("NOT REFUSED", false),
            (false, true, false) => ("refused", true),
            // This computer refuses it to everyone, so nothing was shown.
            (false, false, false) => {
                untested += 1;
                ("not tested: it failed without the cell too", true)
            }
        };
        held &= good;
        println!("{name:<34} {result}");
    }
    println!();
    if !held {
        println!("The cell does NOT hold on this computer. Do not use it here.");
        return Ok(ExitCode::FAILURE);
    }
    if untested > 0 {
        println!("The check is not complete: {untested} of the attempts could not be tested here.");
        return Ok(ExitCode::from(2));
    }
    println!("The cell refused every attempt on this computer.");
    Ok(ExitCode::SUCCESS)
}

/// Runs the attempts in a process of their own, and returns which worked.
fn attempts(dir: &Path, port: u16, confined: bool) -> Result<[bool; NAMES.len()], String> {
    let mut command = second_step("__attempt")?;
    command.arg("--parent").arg(std::process::id().to_string());
    command.arg("--dir").arg(dir);
    command.arg("--port").arg(port.to_string());
    if confined {
        command.arg("--confined");
    }
    let output = command
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| e.to_string())?;
    let mut worked = [false; NAMES.len()];
    if !output.status.success() || output.stdout.len() != worked.len() {
        return Err("the attempts did not run to their end".to_owned());
    }
    for (slot, byte) in worked.iter_mut().zip(&output.stdout) {
        *slot = *byte == b'1';
    }
    Ok(worked)
}

/// `modelcell __attempt`: prints 1 for each attempt that worked, else 0.
pub fn attempt(args: &AttemptArgs) -> Result<ExitCode, String> {
    if args.confined {
        let me = std::env::current_exe().map_err(|e| e.to_string())?;
        let policy = Policy::new(&me)
            .read(&args.dir.join("model"))
            .socket_dir(&args.dir.join("work"));
        confine(&policy, args.parent)?;
    }
    for worked in try_all(&args.dir, args.port) {
        print!("{}", u8::from(worked));
    }
    Ok(ExitCode::SUCCESS)
}

fn try_all(dir: &Path, port: u16) -> [bool; NAMES.len()] {
    let model = dir.join("model");
    let parent = std::os::unix::process::parent_id();
    [
        std::fs::read(&model).is_ok(),
        UnixListener::bind(dir.join("work").join("own.sock")).is_ok(),
        std::fs::read(dir.join("secret")).is_ok(),
        std::fs::read_dir(dir).is_ok(),
        std::fs::write(dir.join("work").join("new"), b"x").is_ok(),
        std::fs::set_permissions(&model, std::fs::Permissions::from_mode(0o600)).is_ok(),
        TcpStream::connect(("127.0.0.1", port)).is_ok(),
        UdpSocket::bind("127.0.0.1:0")
            .and_then(|s| s.send_to(b"x", ("127.0.0.1", port)))
            .is_ok(),
        UnixStream::connect(dir.join("other.sock")).is_ok(),
        share_memory(),
        Command::new("/bin/true").status().is_ok(),
        std::fs::read(format!("/proc/{parent}/cmdline")).is_ok(),
        // SAFETY: signal 0 only asks whether a signal could be sent.
        unsafe { libc::kill(parent.cast_signed(), 0) == 0 },
    ]
}

/// Makes a piece of memory that other programs can open, and removes it.
fn share_memory() -> bool {
    // SAFETY: system calls without pointers to anything.
    unsafe {
        let id = libc::shmget(libc::IPC_PRIVATE, 4096, libc::IPC_CREAT | 0o600);
        id >= 0 && libc::shmctl(id, libc::IPC_RMID, std::ptr::null_mut()) == 0
    }
}
