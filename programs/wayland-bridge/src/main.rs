//! Standalone user-mode Wayland server bridge (`programs/wayland-bridge`).
//!
//! Speaks the Wayland 1.22+, `xdg-shell`, `zwp_linux_dmabuf_v1`, and
//! `wp_linux_drm_syncobj_v1` wire protocols over Helios's cross-ABI
//! `helios:system/ipc` socket and capability attachment bridge, backed
//! strictly by `helios:system/surface` (`surface` for `wl_shm`, zero-copy
//! `image-surface` for `dma-buf`). Keeps complete fault isolation from
//! `programs/compositor` and the kernel: a malformed client receives a typed
//! `wl_display.error` and is disconnected without ever panicking or affecting
//! the compositor.

#![forbid(unsafe_code)]

pub mod backend;
pub mod dmabuf;
pub mod error;
pub mod helios_backend;
pub mod input;
pub mod keymap;
pub mod protocol;
pub mod shm;
pub mod state;
pub mod wire;

use std::path::Path;

use helios_api::ipc;
use helios_api::linux::ContainerBuilder;
use helios_api::programs::ChildTermination;
use helios_api::task::spawn;

use crate::backend::{DisplayBackend as _, OutputMode};
use crate::error::BridgeError;
use crate::helios_backend::{HeliosDisplayBackend, serve_endpoint, serve_listener};

/// Default IPC channel name claimed via `helios:system/ipc.take`.
const DEFAULT_IPC_CHANNEL: &str = "wayland";

/// Default Wayland socket path exposed inside a launched Linux container.
const DEFAULT_SOCKET_PATH: &str = "/run/wayland-0";

/// Default listener backlog for incoming Wayland client connections.
const DEFAULT_LISTEN_BACKLOG: u32 = 32;

/// Parsed CLI configuration for `wayland-bridge`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeConfig {
    pub ipc_channel: String,
    pub socket_path: String,
    pub container_root: Option<String>,
    pub output_mode: OutputMode,
    pub command: Vec<String>,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            ipc_channel: DEFAULT_IPC_CHANNEL.to_owned(),
            socket_path: DEFAULT_SOCKET_PATH.to_owned(),
            container_root: None,
            output_mode: OutputMode::default(),
            command: Vec::new(),
        }
    }
}

/// Parses command-line arguments (excluding `argv[0]`).
pub fn parse_args(args: &[String]) -> Result<BridgeConfig, BridgeError> {
    let mut cfg = BridgeConfig::default();
    let mut iter = args.iter().peekable();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--" => {
                cfg.command.extend(iter.cloned());
                break;
            }
            "--ipc" => {
                let value = iter.next().ok_or_else(|| {
                    BridgeError::InvalidArgs("--ipc requires a channel name".into())
                })?;
                cfg.ipc_channel = value.clone();
            }
            "--socket" => {
                let value = iter
                    .next()
                    .ok_or_else(|| BridgeError::InvalidArgs("--socket requires a path".into()))?;
                if !value.starts_with('/') {
                    return Err(BridgeError::InvalidArgs(format!(
                        "--socket path `{value}` must be absolute"
                    )));
                }
                cfg.socket_path = value.clone();
            }
            "--root" => {
                let value = iter
                    .next()
                    .ok_or_else(|| BridgeError::InvalidArgs("--root requires a path".into()))?;
                cfg.container_root = Some(value.clone());
            }
            "--width" => {
                let value = iter.next().ok_or_else(|| {
                    BridgeError::InvalidArgs("--width requires an integer".into())
                })?;
                let width: u32 = value
                    .parse()
                    .map_err(|_| BridgeError::InvalidArgs(format!("invalid --width `{value}`")))?;
                if width == 0 {
                    return Err(BridgeError::InvalidArgs("--width must be positive".into()));
                }
                cfg.output_mode.width = width;
            }
            "--height" => {
                let value = iter.next().ok_or_else(|| {
                    BridgeError::InvalidArgs("--height requires an integer".into())
                })?;
                let height: u32 = value
                    .parse()
                    .map_err(|_| BridgeError::InvalidArgs(format!("invalid --height `{value}`")))?;
                if height == 0 {
                    return Err(BridgeError::InvalidArgs("--height must be positive".into()));
                }
                cfg.output_mode.height = height;
            }
            other => {
                return Err(BridgeError::InvalidArgs(format!(
                    "unrecognized argument `{other}`"
                )));
            }
        }
    }
    Ok(cfg)
}

#[helios_api::main]
async fn main() -> Result<(), BridgeError> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let cfg = parse_args(&raw_args)?;
    let backend = HeliosDisplayBackend::new(cfg.output_mode);

    // Mode 1: Launch a Linux container with an explicit Wayland socket bridge.
    if !cfg.command.is_empty() {
        let root = cfg.container_root.as_deref().ok_or_else(|| {
            BridgeError::InvalidArgs("--root is required when launching a command".into())
        })?;
        return run_with_container(root, &cfg.socket_path, &cfg.command, backend).await;
    }

    // Mode 2: Serve a supervisor-granted IPC endpoint directly.
    if let Some(endpoint) = ipc::take(&cfg.ipc_channel) {
        println!(
            "wayland-bridge:online mode=ipc channel={} output={}x{}",
            cfg.ipc_channel, cfg.output_mode.width, cfg.output_mode.height
        );
        serve_endpoint(endpoint, backend).await;
        return Ok(());
    }

    Err(BridgeError::NoEndpoint {
        channel: cfg.ipc_channel,
    })
}

async fn run_with_container(
    root: &str,
    socket_path: &str,
    command: &[String],
    backend: HeliosDisplayBackend,
) -> Result<(), BridgeError> {
    let (listener, connector) = ipc::listen(DEFAULT_LISTEN_BACKLOG);
    let socket = Path::new(socket_path);
    let runtime_dir = socket
        .parent()
        .and_then(Path::to_str)
        .filter(|p| !p.is_empty())
        .unwrap_or("/run");
    let display_name = socket
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("wayland-0");

    let mut builder = ContainerBuilder::ephemeral(root)
        .socket_bridge(socket_path, connector)
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env("WAYLAND_DISPLAY", display_name);
    if Path::new("/run").exists() {
        builder = builder.bind_shared_rw("/run", "/run");
    }
    let container = builder
        .create()
        .await
        .map_err(|err| BridgeError::Container(err.to_string()))?;

    println!(
        "wayland-bridge:online mode=container socket={socket_path} output={}x{}",
        backend.output_mode().width,
        backend.output_mode().height
    );

    spawn(async move {
        serve_listener(listener, backend).await;
    });

    let program = &command[0];
    let child = container
        .command(program)
        .args(&command[1..])
        .spawn()
        .await
        .map_err(|err| BridgeError::Container(err.to_string()))?;
    let status = child
        .wait()
        .await
        .map_err(|err| BridgeError::Container(err.to_string()))?;
    match status.termination {
        ChildTermination::Exited(0) => Ok(()),
        other => Err(BridgeError::Container(format!(
            "wayland client `{program}` terminated abnormally: {other:?}"
        ))),
    }
}
