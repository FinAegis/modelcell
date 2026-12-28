//! What a confined program may read and use.

use std::path::{Path, PathBuf};

/// The dynamic loader, which the kernel opens like a program.
pub(crate) const LOADER: &str = "/lib64/ld-linux-x86-64.so.2";

/// The folders of the system's libraries. The program may read files in
/// them, but not list them.
pub(crate) const LIBRARY_DIRS: [&str; 4] = [
    "/lib/x86_64-linux-gnu",
    "/usr/lib/x86_64-linux-gnu",
    "/lib64",
    "/usr/lib64",
];

/// Single system files that the C library and model servers read.
const SYSTEM_FILES: [&str; 6] = [
    "/etc/ld.so.cache",
    "/etc/ssl/openssl.cnf",
    "/etc/localtime",
    "/proc/cpuinfo",
    "/proc/meminfo",
    "/dev/urandom",
];

/// Where the C library and the maths libraries count the processors.
const SYSTEM_DIRS: [&str; 1] = ["/sys/devices/system/cpu"];

/// What NVIDIA's driver reads.
const NVIDIA_READ: [&str; 4] = [
    "/proc/driver/nvidia",
    "/sys/devices",
    "/sys/bus/pci",
    "/usr/lib/wsl",
];

/// What the Vulkan loader, Mesa and libdrm read.
const RENDER_READ: [&str; 9] = [
    "/sys/devices",
    "/sys/bus/pci",
    "/sys/dev/char",
    "/usr/share/vulkan",
    "/etc/vulkan",
    "/usr/local/share/vulkan",
    "/usr/share/drirc.d",
    "/etc/drirc",
    "/usr/share/libdrm",
];

/// Which graphics card the program may use.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Gpu {
    /// None: no device file at all.
    #[default]
    None,
    /// NVIDIA through CUDA: `/dev/nvidia*`, and `/dev/dxg` under WSL.
    Nvidia,
    /// Any card through its render nodes, `/dev/dri/renderD*`. Never a
    /// primary node (`/dev/dri/card*`), which can drive the screen.
    Render,
}

/// Which files a confined program may use. Whatever it does not name is
/// refused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    /// Files and folders it may read. They must exist.
    pub(crate) read: Vec<PathBuf>,
    /// Programs it may run. They must exist.
    pub(crate) execute: Vec<PathBuf>,
    /// The folder in which it may make its UNIX socket. Without one it may
    /// make no socket at all.
    pub(crate) socket_dir: Option<PathBuf>,
    /// Device files it may read, write and control.
    pub(crate) devices: Vec<PathBuf>,
    /// Folders it may list without reading their files.
    pub(crate) list: Vec<PathBuf>,
    /// System files and folders it may read, where they exist.
    pub(crate) system: Vec<PathBuf>,
}

impl Policy {
    /// A policy for one program, which may read the system's libraries and
    /// itself, and nothing else.
    #[must_use]
    pub fn new(program: &Path) -> Self {
        Self {
            execute: vec![program.to_path_buf()],
            system: SYSTEM_FILES
                .iter()
                .chain(&SYSTEM_DIRS)
                .map(PathBuf::from)
                .collect(),
            ..Self::default()
        }
    }

    /// Also lets the program read `path`: one file, or a folder with
    /// everything below it.
    #[must_use]
    pub fn read(mut self, path: &Path) -> Self {
        self.read.push(path.to_path_buf());
        self
    }

    /// Also lets the program see the names of the files in `dir` and below
    /// it, without reading them.
    #[must_use]
    pub fn list(mut self, dir: &Path) -> Self {
        self.list.push(dir.to_path_buf());
        self
    }

    /// Also lets the program listen on a UNIX socket that it makes in
    /// `dir`. It still can connect to nothing.
    #[must_use]
    pub fn socket_dir(mut self, dir: &Path) -> Self {
        self.socket_dir = Some(dir.to_path_buf());
        self
    }

    /// Also lets the program use a graphics card.
    #[must_use]
    pub fn gpu(self, gpu: Gpu) -> Self {
        self.gpu_in(gpu, Path::new("/dev"))
    }

    /// [`Self::gpu`] with the device folder at `dev`, for the tests.
    pub(crate) fn gpu_in(mut self, gpu: Gpu, dev: &Path) -> Self {
        match gpu {
            Gpu::None => {}
            Gpu::Nvidia => {
                // Not the one that sets up the screen.
                let cards = names(dev, "nvidia");
                self.devices
                    .extend(cards.into_iter().filter(|d| !d.ends_with("nvidia-modeset")));
                self.devices.extend(names(dev, "dxg"));
                self.system.extend(NVIDIA_READ.iter().map(PathBuf::from));
            }
            Gpu::Render => {
                let dri = dev.join("dri");
                self.devices.extend(names(&dri, "renderD"));
                self.list.push(dri);
                self.system.extend(RENDER_READ.iter().map(PathBuf::from));
            }
        }
        self
    }

    /// The device files the program may use.
    #[must_use]
    pub fn devices(&self) -> &[PathBuf] {
        &self.devices
    }
}

/// The entries of `dir` whose names start with `prefix`, sorted.
fn names(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(prefix))
        .map(|e| e.path())
        .collect();
    found.sort();
    found
}
