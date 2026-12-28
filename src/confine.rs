//! Puts a [`Policy`] in force on the calling thread.
//!
//! Two parts of the Linux kernel do the work, and both must be in force.
//! **Landlock** refuses files, and on newer kernels also TCP, signals and
//! UNIX sockets. The **seccomp filter** ([`crate::filter`]) refuses what
//! Landlock cannot refuse on every kernel.
//!
//! Nothing that was confined can lift its confinement.

use std::io;
use std::path::{Path, PathBuf};

use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, LandlockStatus, PathBeneath, PathFd, Ruleset,
    RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetStatus, Scope,
};
use seccompiler::BpfProgram;

use crate::filter::filter_for;
use crate::policy::{LIBRARY_DIRS, LOADER, Policy};

/// The highest Landlock version this program knows. The kernel applies the
/// part of it that it knows itself.
const NEWEST: ABI = ABI::V9;

/// Why a program could not be confined. It must not run then.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The kernel has no Landlock, or it is switched off.
    #[error(
        "this kernel does not enforce Landlock ({0}); Linux 5.13 or newer with Landlock switched on is needed"
    )]
    NoLandlock(&'static str),
    /// A file or folder of the policy cannot be opened.
    #[error("{path}: {source}")]
    Path {
        /// The path.
        path: PathBuf,
        /// What the system said.
        source: io::Error,
    },
    /// Landlock refused the rules.
    #[error("Landlock refused the rules: {0}")]
    Landlock(#[from] landlock::RulesetError),
    /// The seccomp filter could not be built or installed.
    #[error("the seccomp filter: {0}")]
    Seccomp(String),
    /// The process's own limits could not be set.
    #[error("the process's limits: {0}")]
    Limits(io::Error),
}

/// A confinement that is built, but not yet in force.
#[derive(Debug)]
pub struct Prepared {
    ruleset: RulesetCreated,
    filter: BpfProgram,
}

/// A confinement in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Confined {
    /// The Landlock version in force.
    pub landlock_abi: u8,
}

/// Builds the confinement of `policy` for the calling process, which may
/// replace itself with another program afterwards. Nothing is in force yet.
///
/// # Errors
///
/// When a file of the policy cannot be opened, or a rule cannot be built.
pub fn prepare(policy: &Policy) -> Result<Prepared, Error> {
    prepare_up_to(policy, NEWEST)
}

/// [`prepare`] with only the rights of Landlock's version `abi`, so that the
/// tests can run the confinement of an older kernel on a newer one.
pub(crate) fn prepare_up_to(policy: &Policy, abi: ABI) -> Result<Prepared, Error> {
    let own_pid = std::process::id();
    let all = AccessFs::from_all(abi);
    let read_file = BitFlags::from(AccessFs::ReadFile);
    let read_dir = AccessFs::ReadFile | AccessFs::ReadDir;
    let execute = AccessFs::ReadFile | AccessFs::Execute;
    let device = (AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::IoctlDev) & all;

    let mut rules = Ruleset::default().handle_access(all)?;
    let network = AccessNet::from_all(abi);
    if !network.is_empty() {
        rules = rules.handle_access(network)?;
    }
    let scopes = Scope::from_all(abi);
    if !scopes.is_empty() {
        rules = rules.scope(scopes)?;
    }
    let mut rules = rules.create()?;

    // What the policy names must exist.
    for path in &policy.read {
        let access = if path.is_dir() { read_dir } else { read_file };
        rules = rules.add_rule(PathBeneath::new(open(path)?, access))?;
    }
    for path in &policy.execute {
        rules = rules.add_rule(PathBeneath::new(open(path)?, execute))?;
    }
    if let Some(dir) = &policy.socket_dir {
        rules = rules.add_rule(PathBeneath::new(open(dir)?, AccessFs::MakeSock))?;
    }
    for path in &policy.devices {
        rules = rules.add_rule(PathBeneath::new(open(path)?, device))?;
    }

    // The system's part: a rule for what exists here.
    let mut system: Vec<(PathBuf, BitFlags<AccessFs>)> = vec![(LOADER.into(), execute)];
    system.extend(LIBRARY_DIRS.iter().map(|d| (d.into(), read_file)));
    system.extend(
        policy
            .list
            .iter()
            .map(|d| (d.clone(), AccessFs::ReadDir.into())),
    );
    system.extend(policy.system.iter().map(|path| {
        let access = if path.is_dir() { read_dir } else { read_file };
        (path.clone(), access)
    }));
    for (path, access) in system {
        if let Ok(fd) = PathFd::new(&path) {
            rules = rules.add_rule(PathBeneath::new(fd, access))?;
        }
    }
    // The C library reads the process's own memory map. Only this file: the
    // rest of `/proc/<pid>` lists every connection of the computer.
    let maps = Path::new("/proc").join(own_pid.to_string()).join("maps");
    rules = rules.add_rule(PathBeneath::new(open(&maps)?, read_file))?;

    Ok(Prepared {
        ruleset: rules,
        filter: filter_for(policy.socket_dir.is_some(), own_pid)
            .map_err(|e| Error::Seccomp(e.to_string()))?,
    })
}

impl Prepared {
    /// Puts the confinement in force on the calling thread and on everything
    /// it starts afterwards. Files that are already open stay usable.
    ///
    /// # Errors
    ///
    /// When the kernel does not enforce a part of it. The caller must not go
    /// on then.
    pub fn apply(self) -> Result<Confined, Error> {
        // No core dump, which would write the conversation to the disk, and
        // no higher priority.
        for resource in [libc::RLIMIT_CORE, libc::RLIMIT_NICE, libc::RLIMIT_RTPRIO] {
            let zero = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: a system call with a pointer to a local structure.
            if unsafe { libc::setrlimit(resource, &raw const zero) } != 0 {
                return Err(Error::Limits(io::Error::last_os_error()));
            }
        }
        seccompiler::apply_filter(&self.filter).map_err(|e| Error::Seccomp(e.to_string()))?;
        let status = self.ruleset.restrict_self()?;
        let abi = match status.landlock {
            LandlockStatus::Available { effective_abi, .. } => effective_abi,
            LandlockStatus::NotEnabled => return Err(Error::NoLandlock("switched off")),
            LandlockStatus::NotImplemented => {
                return Err(Error::NoLandlock("not built into the kernel"));
            }
        };
        if status.ruleset == RulesetStatus::NotEnforced || !status.no_new_privs {
            return Err(Error::NoLandlock("the rules are not enforced"));
        }
        Ok(Confined {
            landlock_abi: u8::try_from(abi as i32).unwrap_or(u8::MAX),
        })
    }
}

/// Opens a path of the policy for its rule.
fn open(path: &Path) -> Result<PathFd, Error> {
    // The crate's own error hides the system's, so ask the system first.
    let fail = |source| Error::Path {
        path: path.to_path_buf(),
        source,
    };
    std::fs::metadata(path).map_err(fail)?;
    PathFd::new(path).map_err(|e| fail(io::Error::other(e.to_string())))
}

#[cfg(test)]
#[path = "confine_tests.rs"]
mod tests;
