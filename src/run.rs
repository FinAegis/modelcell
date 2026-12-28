//! `modelcell run`: starts itself again, and that second process confines
//! itself and becomes the program.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::io;
use std::net::TcpListener;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use modelcell::{Policy, prepare};

use crate::{EnterArgs, RunArgs, proxy, text};

/// The word in the program's arguments that the socket's path replaces.
const SOCKET_WORD: &str = "{socket}";
/// The longest path of a UNIX socket.
const SOCKET_PATH_MAX: usize = 107;

/// A folder that only this user can open, removed when it is dropped.
#[derive(Debug)]
pub struct PrivateDir(PathBuf);

impl PrivateDir {
    /// Makes a new folder with a name that nobody can guess.
    pub fn new() -> Result<Self, String> {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute() && dir.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let mut random = [0_u8; 8];
        io::Read::read_exact(
            &mut std::fs::File::open("/dev/urandom").map_err(|e| e.to_string())?,
            &mut random,
        )
        .map_err(|e| e.to_string())?;
        let dir = base.join(format!("modelcell-{:016x}", u64::from_ne_bytes(random)));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("cannot make the folder {}: {e}", dir.display()))?;
        Ok(Self(dir))
    }

    /// The folder.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `modelcell run`.
pub fn run(args: &RunArgs) -> Result<ExitCode, String> {
    let program = find(&args.program[0])?;
    let mut read = Vec::new();
    for path in &args.read {
        read.push(real(path)?);
    }
    let libraries = libraries_beside(&program);
    if let Some((dir, files)) = &libraries {
        eprintln!(
            "modelcell: the program may also read the {} libraries in {} and list that folder",
            files.len(),
            dir.display()
        );
        read.extend_from_slice(files);
    }

    let wants_socket = args.program.iter().any(|a| has_socket(a));
    if args.listen.is_some() && !wants_socket {
        return Err(format!(
            "--listen needs {SOCKET_WORD} in the program's arguments, such as: llama-server --host {SOCKET_WORD}"
        ));
    }
    let dir = wants_socket.then(PrivateDir::new).transpose()?;
    let socket = dir.as_ref().map(|d| d.path().join("model.sock"));
    if let Some(socket) = &socket
        && socket.as_os_str().len() > SOCKET_PATH_MAX
    {
        return Err(format!("{} is too long for a socket", socket.display()));
    }
    // Taken before the program starts, so that a busy port stops everything.
    let listener = args
        .listen
        .map(|address| TcpListener::bind(address).map_err(|e| format!("{address}: {e}")))
        .transpose()?;

    // The handlers are set first, so that no signal leaves the folder behind.
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        signal_hook::flag::register(signal, Arc::clone(&stop)).map_err(|e| e.to_string())?;
    }

    let mut command = second_step("__enter")?;
    command.arg("--parent").arg(std::process::id().to_string());
    for path in &read {
        command.arg("--read").arg(path);
    }
    if let Some((dir, _)) = &libraries {
        command.arg("--list").arg(dir);
    }
    command.arg("--gpu").arg(match args.gpu {
        crate::GpuArg::None => "none",
        crate::GpuArg::Nvidia => "nvidia",
        crate::GpuArg::Render => "render",
    });
    if let Some(dir) = &dir {
        command.arg("--socket-dir").arg(dir.path());
    }
    command.arg("--").arg(&program);
    for arg in &args.program[1..] {
        command.arg(with_socket(arg, socket.as_deref()));
    }
    // The graphics drivers otherwise keep a cache on the disk.
    command
        .env("CUDA_CACHE_DISABLE", "1")
        .env("MESA_SHADER_CACHE_DISABLE", "true")
        .envs(args.env.iter().map(|(name, value)| (name, value)));
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let output = [
        child
            .stdout
            .take()
            .map(|from| thread::spawn(|| text::copy_text(from, io::stdout()))),
        child
            .stderr
            .take()
            .map(|from| thread::spawn(|| text::copy_text(from, io::stderr()))),
    ];
    if let (Some(listener), Some(socket)) = (listener, socket) {
        if let Ok(address) = listener.local_addr() {
            eprintln!("modelcell: answering at http://{address}");
        }
        proxy::serve(listener, socket);
    }

    let status = wait(&mut child, &stop).map_err(|e| e.to_string())?;
    for reader in output.into_iter().flatten() {
        let _ = reader.join();
    }
    Ok(exit_code(status))
}

/// This program again, for its second step, with nothing of this process's
/// environment or input.
pub fn second_step(step: &str) -> Result<Command, String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut command = Command::new(me);
    command.arg(step).env_clear().stdin(Stdio::null());
    Ok(command)
}

/// Waits for the program, and stops it when a signal asks for that.
fn wait(child: &mut Child, stop: &AtomicBool) -> io::Result<ExitStatus> {
    let mut asked_since = 0_u32;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if stop.load(Ordering::SeqCst) {
            // It gets 5 seconds to end by itself.
            if asked_since == 0 {
                // SAFETY: a signal to a child that has not been waited for.
                unsafe { libc::kill(child.id().cast_signed(), libc::SIGTERM) };
            } else if asked_since == 50 {
                child.kill()?;
            }
            asked_since += 1;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// The program's own exit code, or 128 and the signal that ended it.
fn exit_code(status: ExitStatus) -> ExitCode {
    let code = status
        .code()
        .or_else(|| status.signal().map(|s| 128 + s))
        .unwrap_or(1);
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

/// `modelcell __enter`: returns only when it failed.
pub fn enter(args: &EnterArgs) -> String {
    let program = Path::new(&args.program[0]);
    let mut policy = Policy::new(program).gpu(args.gpu.into());
    for path in &args.read {
        policy = policy.read(path);
    }
    if let Some(dir) = &args.list {
        policy = policy.list(dir);
    }
    if let Some(dir) = &args.socket_dir {
        policy = policy.socket_dir(dir);
    }
    if let Err(message) = confine(&policy, args.parent) {
        return message;
    }
    let error = Command::new(program).args(&args.program[1..]).exec();
    format!("cannot start {}: {error}", program.display())
}

/// Leaves everything of the caller behind, then confines this process.
/// `parent` is the process that started this one.
pub fn confine(policy: &Policy, parent: u32) -> Result<(), String> {
    let prepared = prepare(policy).map_err(|e| e.to_string())?;
    // SAFETY: four system calls without pointers. The process has one
    // thread, and closes files only when it becomes another program.
    unsafe {
        // Its own session: no terminal, and no neighbours in its group.
        if libc::setsid() < 0 {
            return Err(format!("setsid: {}", io::Error::last_os_error()));
        }
        // It ends when `modelcell` ends, also when that is killed.
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
            return Err(format!("prctl: {}", io::Error::last_os_error()));
        }
        // Files that the caller left open do not reach the program. A kernel
        // without the call is older than Landlock.
        if libc::syscall(
            libc::SYS_close_range,
            3_u32,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        ) != 0
        {
            return Err(format!("close_range: {}", io::Error::last_os_error()));
        }
    }
    // The parent may have ended before the signal was asked for.
    if std::os::unix::process::parent_id() != parent {
        return Err("the program that started this one has ended".to_owned());
    }
    prepared.apply().map(drop).map_err(|e| e.to_string())
}

/// The program's real path: a path, or a name that is looked up in `PATH`.
fn find(name: &OsStr) -> Result<PathBuf, String> {
    let path = Path::new(name);
    if path.components().count() > 1 {
        return real(path);
    }
    std::env::var_os("PATH")
        .iter()
        .flat_map(std::env::split_paths)
        .map(|dir| dir.join(path))
        .find(|p| {
            std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
        .ok_or_else(|| format!("{} was not found", path.display()))
        .and_then(|p| real(&p))
}

/// The path without links, because the rules follow the real file.
fn real(path: &Path) -> Result<PathBuf, String> {
    std::fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// llama.cpp keeps its libraries next to its programs, and lists the folder
/// to find the one for this processor. The folder may hold other files too,
/// such as a folder of downloads, so only the libraries can be read.
fn libraries_beside(program: &Path) -> Option<(PathBuf, Vec<PathBuf>)> {
    let dir = program.parent()?;
    let files: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| is_library(p))
        // A link must lead to a library in the same folder: in a downloaded
        // folder it could lead to a key of the person.
        .filter_map(|p| std::fs::canonicalize(p).ok())
        .filter(|p| p.is_file() && p.parent() == Some(dir) && is_library(p))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    files
        .iter()
        .any(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("libggml"))
        })
        .then(|| (dir.to_path_buf(), files))
}

fn is_library(path: &Path) -> bool {
    path.file_name().is_some_and(|name| {
        let name = name.to_string_lossy();
        name.starts_with("lib") && name.contains(".so")
    })
}

fn has_socket(arg: &OsStr) -> bool {
    arg.to_str().is_some_and(|a| a.contains(SOCKET_WORD))
}

fn with_socket(arg: &OsStr, socket: Option<&Path>) -> OsString {
    match (arg.to_str(), socket.and_then(Path::to_str)) {
        (Some(text), Some(socket)) if text.contains(SOCKET_WORD) => {
            text.replace(SOCKET_WORD, socket).into()
        }
        _ => arg.to_owned(),
    }
}
