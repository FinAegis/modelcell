//! The seccomp filter: which system calls a confined program may not make.
//!
//! It refuses them with `EPERM` and allows every other call, because a model
//! server's own needs differ between versions and cards.

use std::collections::BTreeMap;

use seccompiler::{
    BackendError, BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition,
    SeccompFilter, SeccompRule, TargetArch, sock_filter,
};

/// The x32 bit of a system call number (seccomp(2)).
pub(crate) const X32_BIT: u32 = 0x4000_0000;
/// `AUDIT_ARCH_X86_64`.
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
/// Calls that the libc crate does not name yet: Linux 6.13 and 6.17.
const SYS_SETXATTRAT: i64 = 463;
const SYS_REMOVEXATTRAT: i64 = 466;
const SYS_FILE_SETATTR: i64 = 469;

/// `fcntl` commands that make the kernel signal another process, take a
/// lease on a file or watch a folder.
const FCNTL_REFUSED: [u64; 5] = [
    8,    // F_SETOWN
    15,   // F_SETOWN_EX
    10,   // F_SETSIG
    1024, // F_SETLEASE
    1026, // F_NOTIFY
];
/// `ioctl` requests that name the process to signal for a socket, or type
/// into the person's terminal.
const IOCTL_REFUSED: [u64; 4] = [
    0x8901, // FIOSETOWN
    0x8902, // SIOCSPGRP
    0x5412, // TIOCSTI
    0x541C, // TIOCLINUX
];
/// The bits of `socket`'s second argument that name the type.
const SOCK_TYPE_MASK: u64 = 0xf;

/// Calls that a program needs for a listener of its own.
const LISTENER_CALLS: [i64; 5] = [
    libc::SYS_socket,
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_accept,
    libc::SYS_accept4,
];

/// Calls that are refused whatever their arguments.
pub(crate) const REFUSED: &[i64] = &[
    // Sockets and connections.
    libc::SYS_socket,
    libc::SYS_connect,
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_accept,
    libc::SYS_accept4,
    // io_uring runs socket and file calls outside this filter.
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    // New processes and namespaces. Threads: see `clone` below.
    libc::SYS_fork,
    libc::SYS_vfork,
    libc::SYS_unshare,
    libc::SYS_setns,
    // Changes of files that Landlock does not cover on every kernel.
    libc::SYS_truncate,
    libc::SYS_creat,
    libc::SYS_chmod,
    libc::SYS_fchmod,
    libc::SYS_fchmodat,
    libc::SYS_fchmodat2,
    libc::SYS_chown,
    libc::SYS_fchown,
    libc::SYS_lchown,
    libc::SYS_fchownat,
    libc::SYS_setxattr,
    libc::SYS_lsetxattr,
    libc::SYS_fsetxattr,
    SYS_SETXATTRAT,
    libc::SYS_removexattr,
    libc::SYS_lremovexattr,
    libc::SYS_fremovexattr,
    SYS_REMOVEXATTRAT,
    SYS_FILE_SETATTR,
    libc::SYS_utime,
    libc::SYS_utimes,
    libc::SYS_futimesat,
    libc::SYS_utimensat,
    // Watching files, and opening them without a path.
    libc::SYS_inotify_init,
    libc::SYS_inotify_init1,
    libc::SYS_inotify_add_watch,
    libc::SYS_fanotify_init,
    libc::SYS_fanotify_mark,
    libc::SYS_name_to_handle_at,
    libc::SYS_open_by_handle_at,
    // Other processes.
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_process_madvise,
    libc::SYS_pidfd_open,
    libc::SYS_pidfd_getfd,
    libc::SYS_pidfd_send_signal,
    libc::SYS_tkill,
    libc::SYS_kcmp,
    libc::SYS_migrate_pages,
    libc::SYS_move_pages,
    // Limits and priorities.
    libc::SYS_setrlimit,
    libc::SYS_sched_setscheduler,
    libc::SYS_sched_setparam,
    libc::SYS_sched_setattr,
    libc::SYS_ioprio_set,
    // Memory, messages and locks shared between programs: anything of the
    // same person is open to them, and Landlock does not cover them.
    libc::SYS_shmget,
    libc::SYS_shmat,
    libc::SYS_shmctl,
    libc::SYS_msgget,
    libc::SYS_msgsnd,
    libc::SYS_msgrcv,
    libc::SYS_msgctl,
    libc::SYS_semget,
    libc::SYS_semop,
    libc::SYS_semtimedop,
    libc::SYS_semctl,
    libc::SYS_mq_open,
    libc::SYS_mq_unlink,
    // The kernel's log.
    libc::SYS_syslog,
    // Interfaces of the kernel that a model server never needs.
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_open_tree,
    libc::SYS_move_mount,
    libc::SYS_fsopen,
];

/// The filter for the process `own_pid`. With `listener` the program may
/// make UNIX stream sockets and listen on them. It may never connect.
pub(crate) fn filter_for(listener: bool, own_pid: u32) -> Result<BpfProgram, BackendError> {
    let when = |arg, op, value| SeccompCondition::new(arg, SeccompCmpArgLen::Dword, op, value);
    let when_long = |arg, op, value| SeccompCondition::new(arg, SeccompCmpArgLen::Qword, op, value);
    let pid = u64::from(own_pid);
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = REFUSED
        .iter()
        .filter(|call| !listener || !LISTENER_CALLS.contains(call))
        .map(|&call| (call, Vec::new()))
        .collect();

    // Sockets and pairs: UNIX streams only. A datagram socket would reach
    // other programs with `sendto`, without `connect`.
    let mut not_unix_stream = vec![SeccompRule::new(vec![when(
        0,
        SeccompCmpOp::Ne,
        u64::from(libc::AF_UNIX.cast_unsigned()),
    )?])?];
    let stream = u64::from(libc::SOCK_STREAM.cast_unsigned());
    for kind in (0..=SOCK_TYPE_MASK).filter(|&k| k != stream) {
        not_unix_stream.push(SeccompRule::new(vec![when(
            1,
            SeccompCmpOp::MaskedEq(SOCK_TYPE_MASK),
            kind,
        )?])?);
    }
    if listener {
        rules.insert(libc::SYS_socket, not_unix_stream.clone());
    }
    rules.insert(libc::SYS_socketpair, not_unix_stream);

    // `clone` starts a process, unless it asks for a thread.
    let thread = u64::from(libc::CLONE_THREAD.cast_unsigned());
    rules.insert(
        libc::SYS_clone,
        vec![SeccompRule::new(vec![when_long(
            0,
            SeccompCmpOp::MaskedEq(thread),
            0,
        )?])?],
    );

    // A process ID that is neither the program's own nor 0, the caller.
    let another = |arg| -> Result<SeccompRule, BackendError> {
        SeccompRule::new(vec![
            when(arg, SeccompCmpOp::Ne, pid)?,
            when(arg, SeccompCmpOp::Ne, 0)?,
        ])
    };
    rules.insert(libc::SYS_kill, vec![another(0)?]);
    for call in [
        libc::SYS_tgkill,
        libc::SYS_rt_sigqueueinfo,
        libc::SYS_rt_tgsigqueueinfo,
    ] {
        rules.insert(
            call,
            vec![SeccompRule::new(vec![when(0, SeccompCmpOp::Ne, pid)?])?],
        );
    }
    // Threads of its own may be bound to processors, by the ID 0 only: the
    // IDs of its other threads are not known in advance.
    rules.insert(
        libc::SYS_sched_setaffinity,
        vec![SeccompRule::new(vec![when(0, SeccompCmpOp::Ne, 0)?])?],
    );
    // It may read its own limits and change none.
    rules.insert(
        libc::SYS_prlimit64,
        vec![
            another(0)?,
            SeccompRule::new(vec![when_long(2, SeccompCmpOp::Ne, 0)?])?,
        ],
    );
    // It may lower its own priority only: `RLIMIT_NICE` is 0.
    rules.insert(
        libc::SYS_setpriority,
        vec![
            SeccompRule::new(vec![when(
                0,
                SeccompCmpOp::Ne,
                u64::from(libc::PRIO_PROCESS),
            )?])?,
            another(1)?,
        ],
    );

    let one_of = |arg, values: &[u64]| -> Result<Vec<SeccompRule>, BackendError> {
        values
            .iter()
            .map(|&value| SeccompRule::new(vec![when(arg, SeccompCmpOp::Eq, value)?]))
            .collect()
    };
    rules.insert(libc::SYS_fcntl, one_of(1, &FCNTL_REFUSED)?);
    rules.insert(libc::SYS_ioctl, one_of(1, &IOCTL_REFUSED)?);
    // It ends when the program that started it ends, and cannot change that.
    rules.insert(
        libc::SYS_prctl,
        one_of(0, &[u64::from(libc::PR_SET_PDEATHSIG.cast_unsigned())])?,
    );

    // Emptying a file by opening it, which Landlock covers from version 3,
    // and connecting while sending (TCP Fast Open).
    let truncate = u64::from(libc::O_TRUNC.cast_unsigned());
    let fast_open = u64::from(libc::MSG_FASTOPEN.cast_unsigned());
    for (call, arg, flag) in [
        (libc::SYS_open, 1, truncate),
        (libc::SYS_openat, 2, truncate),
        (libc::SYS_sendto, 3, fast_open),
        (libc::SYS_sendmsg, 2, fast_open),
        (libc::SYS_sendmmsg, 3, fast_open),
    ] {
        rules.insert(
            call,
            vec![SeccompRule::new(vec![when(
                arg,
                SeccompCmpOp::MaskedEq(flag),
                flag,
            )?])?],
        );
    }

    let body = BpfProgram::try_from(SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM.cast_unsigned()),
        TargetArch::x86_64,
    )?)?;
    let mut program = prologue();
    program.extend(body);
    Ok(program)
}

/// The first instructions, after the example of seccomp(2). They kill a
/// process that calls the 32-bit interface, refuse every x32 call, and
/// answer `clone3` and `openat2` with `ENOSYS`: their flags are in memory,
/// which a filter cannot read, and callers fall back to the older calls.
fn prologue() -> Vec<sock_filter> {
    const LOAD: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
    const EQUAL: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
    const AT_LEAST: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K
    const RETURN: u16 = 0x06; // BPF_RET | BPF_K
    const NUMBER: u32 = 0;
    const ARCH: u32 = 4;
    let op = |code, k, jt, jf| sock_filter { code, jt, jf, k };
    let errno = |e: i32| libc::SECCOMP_RET_ERRNO | e.cast_unsigned();
    let number = |call: i64| u32::try_from(call).unwrap_or(u32::MAX);
    vec![
        op(LOAD, ARCH, 0, 0),
        op(EQUAL, AUDIT_ARCH_X86_64, 1, 0),
        op(RETURN, libc::SECCOMP_RET_KILL_PROCESS, 0, 0),
        op(LOAD, NUMBER, 0, 0),
        op(AT_LEAST, X32_BIT, 0, 1),
        op(RETURN, errno(libc::EPERM), 0, 0),
        op(EQUAL, number(libc::SYS_clone3), 1, 0),
        op(EQUAL, number(libc::SYS_openat2), 0, 1),
        op(RETURN, errno(libc::ENOSYS), 0, 0),
    ]
}
