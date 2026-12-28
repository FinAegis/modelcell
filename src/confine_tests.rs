//! Attacks on the confinement, each at the Landlock versions of older
//! kernels too. Only the attacking thread is confined.

use std::io::{ErrorKind, Write as _};
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use landlock::ABI;

use super::{NEWEST, prepare, prepare_up_to};
use crate::filter::REFUSED;
use crate::policy::{Gpu, Policy};

/// The kernels of Ubuntu 22.04 (1) and Debian 12 (2), the first that covers
/// emptying a file (3), and everything this program knows.
const ABIS: [ABI; 4] = [ABI::V1, ABI::V2, ABI::V3, NEWEST];
const DENIED: Option<ErrorKind> = Some(ErrorKind::PermissionDenied);

/// A home folder with a model, a folder for the socket and a secret.
struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("models")).unwrap();
        std::fs::create_dir(dir.path().join("work")).unwrap();
        std::fs::write(dir.path().join("server"), b"").unwrap();
        std::fs::write(dir.path().join("models/model"), b"model").unwrap();
        std::fs::write(dir.path().join("secret"), b"secret").unwrap();
        Self { dir }
    }

    fn at(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn policy(&self) -> Policy {
        Policy::new(&self.at("server"))
            .read(&self.at("models"))
            .socket_dir(&self.at("work"))
    }
}

/// Runs `body` in a thread confined to `policy` with the rights of `abi`.
fn confined<T: Send + 'static>(
    abi: ABI,
    policy: Policy,
    body: impl FnOnce() -> T + Send + 'static,
) -> T {
    std::thread::spawn(move || {
        prepare_up_to(&policy, abi).unwrap().apply().unwrap();
        body()
    })
    .join()
    .unwrap()
}

fn kind<T>(result: std::io::Result<T>) -> Option<ErrorKind> {
    result.err().map(|e| e.kind())
}

#[test]
fn each_refused_call_is_named_once() {
    let mut unique = REFUSED.to_vec();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), REFUSED.len());
}

#[test]
fn a_missing_model_is_an_error() {
    let home = Home::new();
    let error = prepare(&home.policy().read(&home.at("missing"))).unwrap_err();
    assert!(error.to_string().contains("missing"), "{error}");
}

#[test]
fn it_reads_the_model_and_nothing_else() {
    for abi in ABIS {
        let home = Home::new();
        let link = home.at("models/link");
        std::os::unix::fs::symlink(home.at("secret"), &link).unwrap();
        let (model, models, work) = (home.at("models/model"), home.at("models"), home.at("work"));
        let secret = home.at("secret");
        let root = home.dir.path().to_path_buf();
        let results = confined(abi, home.policy(), move || {
            let append = std::fs::OpenOptions::new()
                .append(true)
                .open(&model)
                .and_then(|mut f| f.write_all(b"x"));
            let around = Path::new("/proc/self/root").join(secret.strip_prefix("/").unwrap());
            [
                ("read the model", kind(std::fs::read(&model)), None),
                (
                    "random numbers",
                    kind(std::fs::File::open("/dev/urandom")),
                    None,
                ),
                ("list its folder", kind(std::fs::read_dir(&models)), None),
                ("read a secret", kind(std::fs::read(&secret)), DENIED),
                ("through a link", kind(std::fs::read(&link)), DENIED),
                ("through /proc", kind(std::fs::read(around)), DENIED),
                ("list the home", kind(std::fs::read_dir(&root)), DENIED),
                ("add to the model", kind(append), DENIED),
                ("delete it", kind(std::fs::remove_file(&model)), DENIED),
                (
                    "write",
                    kind(std::fs::write(work.join("new"), b"x")),
                    DENIED,
                ),
                (
                    "change the rights of a secret",
                    kind(std::fs::set_permissions(
                        &secret,
                        std::fs::Permissions::from_mode(0o666),
                    )),
                    DENIED,
                ),
                ("the user list", kind(std::fs::read("/etc/passwd")), DENIED),
                (
                    "the computer's connections",
                    kind(std::fs::read(format!(
                        "/proc/{}/net/tcp",
                        std::process::id()
                    ))),
                    DENIED,
                ),
            ]
        });
        for (what, result, expected) in results {
            assert_eq!(result, expected, "{what} at {abi:?}");
        }
        assert_eq!(std::fs::read(home.at("models/model")).unwrap(), b"model");
    }
}

#[test]
fn it_listens_on_its_socket_and_reaches_no_one() {
    for abi in ABIS {
        let home = Home::new();
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = tcp.local_addr().unwrap();
        // Other programs' sockets, by a path and by an abstract name.
        let bus = home.at("bus");
        let _bus = UnixListener::bind(&bus).unwrap();
        let log = home.at("log");
        let log_socket = UnixDatagram::bind(&log).unwrap();
        let name = format!("modelcell-{}-{abi:?}", std::process::id());
        let name = SocketAddr::from_abstract_name(name).unwrap();
        let named_socket = UnixDatagram::bind_addr(&name).unwrap();
        for socket in [&log_socket, &named_socket] {
            socket.set_nonblocking(true).unwrap();
        }
        let work = home.at("work");
        let outside = home.at("outside.sock");
        let results = confined(abi, home.policy(), move || {
            let send = |to: &dyn Fn(&UnixDatagram) -> std::io::Result<usize>| {
                kind(UnixDatagram::unbound().and_then(|s| to(&s)))
            };
            let thread = std::thread::spawn(|| 7).join().ok();
            [
                ("listen", kind(UnixListener::bind(work.join("s"))), None),
                (
                    "a thread",
                    (thread != Some(7)).then_some(ErrorKind::Other),
                    None,
                ),
                (
                    "listen elsewhere",
                    kind(UnixListener::bind(outside)),
                    DENIED,
                ),
                ("tcp", kind(std::net::TcpStream::connect(address)), DENIED),
                (
                    "tcp listener",
                    kind(std::net::TcpListener::bind("127.0.0.1:0")),
                    DENIED,
                ),
                (
                    "udp",
                    kind(std::net::UdpSocket::bind("127.0.0.1:0")),
                    DENIED,
                ),
                (
                    "a program's socket",
                    kind(UnixStream::connect(&bus)),
                    DENIED,
                ),
                ("datagram", send(&|s| s.send_to(b"x", &log)), DENIED),
                (
                    "named datagram",
                    send(&|s| s.send_to_addr(b"x", &name)),
                    DENIED,
                ),
                ("datagram pair", kind(UnixDatagram::pair()), DENIED),
                (
                    "a program",
                    kind(std::process::Command::new("/bin/true").status()),
                    DENIED,
                ),
            ]
        });
        for (what, result, expected) in results {
            assert_eq!(result, expected, "{what} at {abi:?}");
        }
        for socket in [log_socket, named_socket] {
            assert!(socket.recv(&mut [0; 4]).is_err(), "nothing arrived");
        }
    }
}

#[test]
fn without_a_socket_folder_it_makes_no_socket() {
    let home = Home::new();
    let work = home.at("work");
    let policy = Policy::new(&home.at("server")).read(&work);
    let result = confined(NEWEST, policy, move || {
        kind(UnixListener::bind(work.join("s")))
    });
    assert_eq!(result, DENIED);
}

#[test]
fn it_leaves_other_processes_alone() {
    for abi in ABIS {
        let home = Home::new();
        let mut other = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let pid = other.id().cast_signed();
        let results = confined(abi, home.policy(), move || {
            let limit = libc::rlimit {
                rlim_cur: 3,
                rlim_max: 3,
            };
            let mut old = limit;
            let (_, pair) = UnixStream::pair().unwrap();
            let fd = std::os::fd::AsRawFd::as_raw_fd(&pair);
            let error = |result: libc::c_int| {
                (result < 0).then(|| std::io::Error::last_os_error().raw_os_error().unwrap())
            };
            let eperm = Some(libc::EPERM);
            let limits = libc::RLIMIT_NOFILE;
            // SAFETY: system calls with numbers and pointers to local
            // structures.
            unsafe {
                [
                    ("kill", error(libc::kill(pid, libc::SIGKILL)), eperm),
                    ("signal everyone", error(libc::kill(-1, 0)), eperm),
                    (
                        "its limits",
                        error(libc::prlimit(pid, limits, &raw const limit, &raw mut old)),
                        eperm,
                    ),
                    (
                        "own limits",
                        error(libc::setrlimit(limits, &raw const limit)),
                        eperm,
                    ),
                    (
                        "its priority",
                        error(libc::setpriority(
                            libc::PRIO_PROCESS,
                            pid.cast_unsigned(),
                            19,
                        )),
                        eperm,
                    ),
                    (
                        "a higher priority of its own",
                        error(libc::setpriority(libc::PRIO_PROCESS, 0, -5)),
                        Some(libc::EACCES),
                    ),
                    (
                        "the process to signal for a socket",
                        error(libc::fcntl(fd, libc::F_SETOWN, pid)),
                        eperm,
                    ),
                    (
                        "typing into a terminal",
                        error(libc::ioctl(fd, libc::TIOCSTI, &0_u8)),
                        eperm,
                    ),
                    (
                        "reading its own limits",
                        error(libc::getrlimit(limits, &raw mut old)),
                        None,
                    ),
                ]
            }
        });
        let alive = other.try_wait().unwrap().is_none();
        let _ = other.kill();
        let _ = other.wait();
        for (what, result, expected) in results {
            assert_eq!(result, expected, "{what} at {abi:?}");
        }
        assert!(alive);
    }
}

#[test]
fn it_cannot_empty_a_file_that_it_may_read() {
    for abi in ABIS {
        let home = Home::new();
        let model = home.at("models/model");
        let result = confined(abi, home.policy(), move || {
            kind(
                std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_TRUNC)
                    .open(model),
            )
        });
        assert_eq!(result, DENIED, "{abi:?}");
        assert_eq!(std::fs::read(home.at("models/model")).unwrap(), b"model");
    }
}

/// Memory, messages and locks between programs have no files and no sockets,
/// so neither Landlock nor the socket rules cover them.
#[test]
fn it_shares_nothing_with_other_programs() {
    let home = Home::new();
    // SAFETY: a piece of memory of this process, removed below.
    let shared = unsafe { libc::shmget(libc::IPC_PRIVATE, 4096, libc::IPC_CREAT | 0o600) };
    assert!(shared >= 0);
    let results = confined(NEWEST, home.policy(), move || {
        let call = |number: i64, a: i64, b: i64, c: i64| {
            // SAFETY: refused before the kernel looks at the arguments. If
            // one were not, it would fail on them, and the test with it.
            let result = unsafe { libc::syscall(number, a, b, c, 0) };
            (result < 0).then(|| std::io::Error::last_os_error().raw_os_error().unwrap())
        };
        let id = i64::from(shared);
        let make = i64::from(libc::IPC_CREAT | 0o600);
        [
            ("open shared memory", call(libc::SYS_shmat, id, 0, 0)),
            ("look at it", call(libc::SYS_shmctl, id, 2, 0)),
            ("make some", call(libc::SYS_shmget, 0, 4096, make)),
            ("make a queue", call(libc::SYS_msgget, 0, make, 0)),
            ("send", call(libc::SYS_msgsnd, 0, 0, 0)),
            ("receive", call(libc::SYS_msgrcv, 0, 0, 0)),
            ("look at a queue", call(libc::SYS_msgctl, 0, 2, 0)),
            ("make a lock", call(libc::SYS_semget, 0, 1, make)),
            ("use a lock", call(libc::SYS_semop, 0, 0, 0)),
            ("look at a lock", call(libc::SYS_semctl, 0, 0, 2)),
            ("open a named queue", call(libc::SYS_mq_open, 0, 0, 0)),
            ("delete a named queue", call(libc::SYS_mq_unlink, 0, 0, 0)),
            ("the kernel's log", call(libc::SYS_syslog, 3, 0, 0)),
            (
                "outlive modelcell",
                call(libc::SYS_prctl, i64::from(libc::PR_SET_PDEATHSIG), 0, 0),
            ),
        ]
    });
    // SAFETY: removes the piece of memory made above.
    unsafe { libc::shmctl(shared, libc::IPC_RMID, std::ptr::null_mut()) };
    for (what, result) in results {
        assert_eq!(result, Some(libc::EPERM), "{what}");
    }
}

/// A folder of plain files plays `/dev`.
#[test]
fn a_card_opens_its_own_devices_only() {
    let home = Home::new();
    let dev = home.at("dev");
    std::fs::create_dir_all(dev.join("dri")).unwrap();
    for name in [
        "nvidia0",
        "nvidia-modeset",
        "nvidiactl",
        "sda",
        "dri/renderD128",
        "dri/card0",
    ] {
        std::fs::write(dev.join(name), b"").unwrap();
    }
    let none = home.policy().gpu_in(Gpu::None, &dev);
    assert!(none.devices().is_empty());
    let nvidia = home.policy().gpu_in(Gpu::Nvidia, &dev);
    assert_eq!(
        nvidia.devices(),
        [dev.join("nvidia0"), dev.join("nvidiactl")]
    );
    let render = home.policy().gpu_in(Gpu::Render, &dev);
    let results = confined(NEWEST, render, move || {
        let open = |name: &str| {
            kind(
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(dev.join(name)),
            )
        };
        ["dri/renderD128", "dri/card0", "nvidia0", "sda"].map(open)
    });
    assert_eq!(results, [None, DENIED, DENIED, DENIED]);
}
