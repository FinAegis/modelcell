//! The program `modelcell` itself, with a stand-in for a model server.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const MODELCELL: &str = env!("CARGO_BIN_EXE_modelcell");

fn echo_server() -> PathBuf {
    Path::new(MODELCELL).with_file_name("examples/echo_server")
}

#[test]
fn the_cell_holds_on_this_computer() {
    let output = Command::new(MODELCELL).arg("check").output().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{text}");
    assert_eq!(text.matches(" refused\n").count(), 11, "{text}");
}

/// A folder with a llama.cpp library may hold a person's files too.
#[test]
fn files_beside_the_program_stay_closed() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("cat");
    std::fs::copy("/bin/cat", &program).unwrap();
    std::fs::write(dir.path().join("libggml.so"), "library").unwrap();
    std::fs::write(dir.path().join("key"), "hidden").unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    std::fs::write(elsewhere.path().join("libkey.so"), "hidden").unwrap();
    for (link, target) in [
        ("libinside.so", dir.path().join("key")),
        ("liboutside.so", elsewhere.path().join("libkey.so")),
        ("libgood.so", dir.path().join("libggml.so")),
    ] {
        std::os::unix::fs::symlink(target, dir.path().join(link)).unwrap();
    }
    let output = Command::new(MODELCELL)
        .args(["run", "--"])
        .arg(&program)
        .args(
            ["libgood.so", "key", "libinside.so", "liboutside.so"]
                .map(|name| dir.path().join(name)),
        )
        .output()
        .unwrap();
    assert_eq!(output.stdout, b"library");
    assert!(!output.status.success());
}

struct Running {
    child: Child,
    address: String,
    dir: tempfile::TempDir,
}

/// Starts the stand-in and waits until its cell answers.
fn start() -> Running {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("model"), "weights").unwrap();
    std::fs::write(dir.path().join("secret"), "hidden").unwrap();
    let mut child = Command::new(MODELCELL)
        .args(["run", "--listen", "127.0.0.1:0", "--read"])
        .arg(dir.path().join("model"))
        .arg("--")
        .arg(echo_server())
        .arg("{socket}")
        .arg(dir.path().join("model"))
        .arg(dir.path().join("secret"))
        .env("XDG_RUNTIME_DIR", dir.path())
        .env("API_TOKEN", "must not reach the program")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stderr.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    let address = line.trim().rsplit('/').next().unwrap().to_owned();
    Running {
        child,
        address,
        dir,
    }
}

/// Sends a line and reads the answer, once the server listens.
fn ask(address: &str, line: &str) -> String {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let mut stream = TcpStream::connect(address).unwrap();
        let mut answer = String::new();
        let _ = stream.write_all(line.as_bytes());
        let _ = stream.read_to_string(&mut answer);
        if !answer.is_empty() || line == "quit\n" {
            return answer;
        }
        assert!(Instant::now() < end, "no answer");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The private folders left in the runtime folder.
fn left_behind(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("modelcell-"))
        .count()
}

#[test]
fn a_server_answers_from_its_cell() {
    let mut running = start();
    assert_eq!(ask(&running.address, "hello\n"), "HELLO\n");
    ask(&running.address, "quit\n");
    let mut text = String::new();
    running
        .child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    // Its own exit code, its own text without terminal commands, no secret,
    // and only the two variables that switch the drivers' caches off.
    assert_eq!(running.child.wait().unwrap().code(), Some(7));
    assert_eq!(
        text,
        "model: weights\nsecret: None\nenvironment: 2\nready\n"
    );
    assert_eq!(left_behind(running.dir.path()), 0);
}

#[test]
fn stopping_modelcell_stops_the_server_and_leaves_nothing() {
    for (signal, cleaned) in [(libc::SIGTERM, true), (libc::SIGKILL, false)] {
        let mut running = start();
        ask(&running.address, "hello\n");
        let children = format!("/proc/{0}/task/{0}/children", running.child.id());
        let server = std::fs::read_to_string(children).unwrap();
        let server = PathBuf::from(format!("/proc/{}", server.trim()));
        assert!(server.exists());
        // SAFETY: a signal to a child that has not been waited for.
        unsafe { libc::kill(running.child.id().cast_signed(), signal) };
        running.child.wait().unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        while server.exists() {
            assert!(Instant::now() < end, "the server still runs");
            std::thread::sleep(Duration::from_millis(20));
        }
        if cleaned {
            assert_eq!(left_behind(running.dir.path()), 0);
        }
    }
}

#[test]
fn mistakes_are_refused_before_anything_starts() {
    let cases: [(&[&str], &str); 4] = [
        (&["--listen", "0.0.0.0:0", "--", "true"], "own address"),
        (&["--listen", "127.0.0.1:0", "--", "true"], "{socket}"),
        (
            &["--read", "/no/such/model", "--", "true"],
            "/no/such/model",
        ),
        (&["--", "no-such-program"], "was not found"),
    ];
    for (args, message) in cases {
        let output = Command::new(MODELCELL)
            .arg("run")
            .args(args)
            .output()
            .unwrap();
        let text = String::from_utf8(output.stderr).unwrap();
        assert!(!output.status.success() && text.contains(message), "{text}");
    }
}
