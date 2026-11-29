//! Host-side packet paths the inspector can give a Helios guest.
//!
//! The portable default is QEMU's built-in `user` (slirp) backend: it
//! needs no privileges and no host provisioning, but it emulates a single
//! queue pair inside the QEMU process and offers neither segmentation nor
//! checksum offload. Nothing the guest's virtio-net driver negotiates for
//! performance — `VIRTIO_NET_F_MQ`, `HOST_TSO4/6`, `CSUM` — is observable
//! through it, so a measurement taken over slirp says nothing about the
//! driver's multi-queue or offload paths.
//!
//! The other backends exist so those paths can be measured. On Linux a
//! multi-queue `tap` device with `vhost=on` gives the guest real per-CPU
//! queue pairs served by the host kernel's vhost-net threads, with
//! checksum and TSO offload negotiated end to end. On macOS the `vmnet`
//! framework backends give a real host packet path (still single queue),
//! and `socket-vmnet` reaches the same framework through an unprivileged
//! daemon.
//!
//! Every backend states which host it needs, how many queue pairs it can
//! serve, and which options it consumes. A combination a backend cannot
//! satisfy is a typed error from [`VmNetwork::render`] — the inspector
//! never quietly degrades a requested backend into a weaker one, because
//! a silently downgraded packet path turns a performance measurement into
//! a lie.

use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io::Write as _;
use std::net::Ipv4Addr;
use std::os::unix::fs::FileTypeExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use clap::{Args as ClapArgs, ValueEnum};
use console::style;
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

use super::VirtioDeviceProfile;
use super::qemu::QemuOptions;

/// QEMU netdev identifier shared by the backend and the device.
const NET_ID: &str = "net0";

/// QEMU object identifier of the optional packet-capture filter.
const NET_DUMP_ID: &str = "netdump0";

/// Bytes of each captured frame written to the pcap. A coalesced
/// receive frame can reach 64 KiB, and a capture that truncated it
/// would hide exactly the segmentation the driver negotiated.
const PCAP_SNAP_LEN: u32 = 65_550;

/// File descriptor `socket_vmnet_client` hands the QEMU it execs.
const SOCKET_VMNET_FD: u8 = 3;

/// Default `socket_vmnet` endpoint created by the upstream launchd job.
const DEFAULT_SOCKET_VMNET_PATH: &str = "/opt/socket_vmnet/var/run/socket_vmnet";

/// Default `socket_vmnet` launcher, resolved through `PATH`.
const DEFAULT_SOCKET_VMNET_CLIENT: &str = "socket_vmnet_client";

/// `IFNAMSIZ - 1`: the longest interface name the Linux kernel accepts.
const MAX_INTERFACE_NAME_LEN: usize = 15;

/// `IFF_MULTI_QUEUE` from `linux/if_tun.h`.
const IFF_MULTI_QUEUE: u32 = 0x0100;

/// Where sysfs publishes per-interface state.
const SYSFS_NET_ROOT: &str = "/sys/class/net";

/// nftables table the tap helper owns end to end.
const NAT_TABLE: &str = "helios-nat";

/// Largest DHCP pool the setup helper carves out of the bridge subnet.
const DHCP_POOL_SIZE: usize = 128;

/// DHCP lease time handed to guests by the optional dnsmasq responder.
const DHCP_LEASE_TIME: &str = "12h";

/// Documentation every diagnostic points at.
const NETWORKING_DOC: &str = "docs/networking.md";

/// The host operating system a backend runs on.
///
/// Carried explicitly rather than read from [`std::env::consts::OS`] at
/// the point of use so backend selection is a pure function the unit
/// tests can drive for both hosts from either host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HostPlatform(&'static str);

impl HostPlatform {
    pub(crate) const LINUX: Self = Self("linux");
    pub(crate) const MACOS: Self = Self("macos");

    /// The host this inspector process is running on.
    pub(crate) fn current() -> Self {
        Self(std::env::consts::OS)
    }
}

impl fmt::Display for HostPlatform {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

/// How a machine profile attaches its virtio-net device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VmNetworkProfile {
    /// Device-tree/MMIO transport, used by the `virt` machines.
    VirtioMmio,
    /// PCI transport, used by `q35`.
    VirtioPci,
}

impl VmNetworkProfile {
    /// QEMU device model implementing this transport.
    fn device_model(self) -> &'static str {
        match self {
            Self::VirtioMmio => "virtio-net-device",
            Self::VirtioPci => "virtio-net-pci",
        }
    }
}

/// Host-side packet path QEMU gives the guest's virtio-net device.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum, Serialize, Deserialize, PartialOrd, Ord,
)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum VmNetworkBackend {
    /// QEMU's built-in slirp stack. Portable, unprivileged, single queue,
    /// no offload.
    #[default]
    User,
    /// A pre-provisioned Linux tap device driven by vhost-net. The only
    /// backend that can serve more than one queue pair.
    Tap,
    /// macOS `vmnet` in shared (NAT) mode. Needs root or the
    /// `com.apple.vm.networking` entitlement.
    VmnetShared,
    /// macOS `vmnet` bridged onto a host interface. Same privileges as
    /// `vmnet-shared`.
    VmnetBridged,
    /// macOS `vmnet` reached through the unprivileged `socket_vmnet`
    /// daemon, which QEMU is exec'd under.
    SocketVmnet,
}

/// Whether a backend consumes an interface name, and what it means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InterfaceNameUse {
    Required(&'static str),
    Rejected,
}

impl VmNetworkBackend {
    /// Stable spelling used by the CLI, the config file, and diagnostics.
    const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Tap => "tap",
            Self::VmnetShared => "vmnet-shared",
            Self::VmnetBridged => "vmnet-bridged",
            Self::SocketVmnet => "socket-vmnet",
        }
    }

    /// QEMU `-netdev` type implementing this backend.
    const fn netdev_kind(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Tap => "tap",
            Self::VmnetShared => "vmnet-shared",
            Self::VmnetBridged => "vmnet-bridged",
            // socket_vmnet hands QEMU an already-connected unix socket.
            Self::SocketVmnet => "socket",
        }
    }

    /// Host this backend needs, or `None` when any host can provide it.
    const fn required_host(self) -> Option<HostPlatform> {
        match self {
            Self::User => None,
            Self::Tap => Some(HostPlatform::LINUX),
            Self::VmnetShared | Self::VmnetBridged | Self::SocketVmnet => Some(HostPlatform::MACOS),
        }
    }

    /// Why this backend cannot serve more than one queue pair, or `None`
    /// when it can.
    const fn single_queue_reason(self) -> Option<&'static str> {
        match self {
            Self::User => {
                Some("QEMU's slirp stack emulates exactly one queue pair inside the QEMU process")
            }
            Self::Tap => None,
            Self::VmnetShared | Self::VmnetBridged => {
                Some("the macOS vmnet framework exposes a single packet path per interface")
            }
            Self::SocketVmnet => Some("socket_vmnet multiplexes every guest onto one unix stream"),
        }
    }

    /// Whether this backend can serve several virtio-net queue pairs.
    const fn supports_multi_queue(self) -> bool {
        self.single_queue_reason().is_none()
    }

    /// Whether `--net-queues` defaults to `--smp` on this backend.
    const fn interface_name(self) -> InterfaceNameUse {
        match self {
            Self::Tap => InterfaceNameUse::Required(
                "the multi-queue tap device created by `helios vm net-setup`",
            ),
            Self::VmnetBridged => {
                InterfaceNameUse::Required("the host interface vmnet bridges onto, such as `en0`")
            }
            Self::User | Self::VmnetShared | Self::SocketVmnet => InterfaceNameUse::Rejected,
        }
    }

    /// Whether `--net-bridge` is meaningful for this backend.
    const fn uses_bridge(self) -> bool {
        matches!(self, Self::Tap)
    }

    /// Whether the `socket_vmnet` options are meaningful for this backend.
    const fn uses_socket_vmnet(self) -> bool {
        matches!(self, Self::SocketVmnet)
    }
}

impl fmt::Display for VmNetworkBackend {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Shape of a virtio-net device property's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VirtioNetPropertyValue {
    /// QEMU `on`/`off` toggle.
    Toggle,
    /// Non-negative integer.
    Count,
}

/// One virtio-net device property `--net-device-prop` accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VirtioNetPropertySpec {
    name: &'static str,
    value: VirtioNetPropertyValue,
    /// Inspector flag that owns this property when the inspector derives
    /// it, so a caller cannot set the same knob from two sources.
    owner: Option<&'static str>,
}

/// The virtio-net device properties the inspector understands.
///
/// Anything outside this table is rejected instead of forwarded: QEMU
/// reports an unknown device property only once the VM is already being
/// created, long after the inspector could have said which name was
/// wrong.
const VIRTIO_NET_PROPERTIES: &[VirtioNetPropertySpec] = &[
    VirtioNetPropertySpec {
        name: "csum",
        value: VirtioNetPropertyValue::Toggle,
        owner: None,
    },
    VirtioNetPropertySpec {
        name: "guest_csum",
        value: VirtioNetPropertyValue::Toggle,
        owner: None,
    },
    VirtioNetPropertySpec {
        name: "host_tso4",
        value: VirtioNetPropertyValue::Toggle,
        owner: None,
    },
    VirtioNetPropertySpec {
        name: "host_tso6",
        value: VirtioNetPropertyValue::Toggle,
        owner: None,
    },
    VirtioNetPropertySpec {
        name: "mrg_rxbuf",
        value: VirtioNetPropertyValue::Toggle,
        owner: None,
    },
    VirtioNetPropertySpec {
        name: "event_idx",
        value: VirtioNetPropertyValue::Toggle,
        owner: None,
    },
    VirtioNetPropertySpec {
        name: "indirect_desc",
        value: VirtioNetPropertyValue::Toggle,
        owner: None,
    },
    VirtioNetPropertySpec {
        name: "packed",
        value: VirtioNetPropertyValue::Toggle,
        owner: Some("--virtio-packed"),
    },
    VirtioNetPropertySpec {
        name: "mq",
        value: VirtioNetPropertyValue::Toggle,
        owner: Some("--net-queues"),
    },
    VirtioNetPropertySpec {
        name: "vectors",
        value: VirtioNetPropertyValue::Count,
        owner: Some("--net-queues"),
    },
    VirtioNetPropertySpec {
        name: "rss",
        value: VirtioNetPropertyValue::Toggle,
        owner: None,
    },
    VirtioNetPropertySpec {
        name: "hash",
        value: VirtioNetPropertyValue::Toggle,
        owner: None,
    },
    VirtioNetPropertySpec {
        name: "notf_coal",
        value: VirtioNetPropertyValue::Toggle,
        owner: None,
    },
    VirtioNetPropertySpec {
        name: "vq_notf_coal",
        value: VirtioNetPropertyValue::Toggle,
        owner: None,
    },
];

fn supported_property_names() -> String {
    VIRTIO_NET_PROPERTIES
        .iter()
        .map(|spec| spec.name)
        .collect::<Vec<_>>()
        .join(", ")
}

/// A validated `key=value` virtio-net device property.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct VirtioNetProperty {
    spec: &'static VirtioNetPropertySpec,
    value: String,
}

impl VirtioNetProperty {
    fn name(&self) -> &'static str {
        self.spec.name
    }
}

impl std::str::FromStr for VirtioNetProperty {
    type Err = VmNetworkError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let (name, value) =
            raw.split_once('=')
                .ok_or_else(|| VmNetworkError::MalformedDeviceProperty {
                    raw: raw.to_owned(),
                })?;
        let spec = VIRTIO_NET_PROPERTIES
            .iter()
            .find(|spec| spec.name == name)
            .ok_or_else(|| VmNetworkError::UnknownDeviceProperty {
                name: name.to_owned(),
                supported: supported_property_names(),
            })?;
        match spec.value {
            VirtioNetPropertyValue::Toggle if !matches!(value, "on" | "off") => {
                return Err(VmNetworkError::NonToggleDeviceProperty {
                    name: spec.name,
                    value: value.to_owned(),
                });
            }
            VirtioNetPropertyValue::Count if value.parse::<u32>().is_err() => {
                return Err(VmNetworkError::NonCountDeviceProperty {
                    name: spec.name,
                    value: value.to_owned(),
                });
            }
            _ => {}
        }
        Ok(Self {
            spec,
            value: value.to_owned(),
        })
    }
}

impl TryFrom<String> for VirtioNetProperty {
    type Error = VmNetworkError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        raw.parse()
    }
}

impl From<VirtioNetProperty> for String {
    fn from(property: VirtioNetProperty) -> Self {
        format!("{}={}", property.spec.name, property.value)
    }
}

/// Everything that can go wrong while turning a requested backend into
/// QEMU arguments.
#[derive(Debug, thiserror::Error)]
pub(crate) enum VmNetworkError {
    #[error("`--net-device-prop {raw}` is not a `key=value` pair")]
    MalformedDeviceProperty { raw: String },

    #[error("unknown virtio-net device property `{name}`; supported properties are {supported}")]
    UnknownDeviceProperty { name: String, supported: String },

    #[error("virtio-net device property `{name}` expects `on` or `off`, got `{value}`")]
    NonToggleDeviceProperty { name: &'static str, value: String },

    #[error("virtio-net device property `{name}` expects a non-negative count, got `{value}`")]
    NonCountDeviceProperty { name: &'static str, value: String },

    #[error(
        "virtio-net device property `{name}` is derived from `{owner}`; \
         pass `{owner}` instead of setting it with --net-device-prop"
    )]
    DerivedDeviceProperty {
        name: &'static str,
        owner: &'static str,
    },

    #[error("virtio-net device property `{name}` was given more than once")]
    DuplicateDeviceProperty { name: &'static str },

    #[error("the `{backend}` network backend needs a {required} host, but this host is {actual}")]
    UnsupportedHost {
        backend: VmNetworkBackend,
        required: HostPlatform,
        actual: HostPlatform,
    },

    #[error(
        "--net-queues {requested} is not available on the `{backend}` network backend: {reason}"
    )]
    UnsupportedQueueCount {
        backend: VmNetworkBackend,
        requested: u16,
        reason: &'static str,
    },

    #[error("--net-queues 0 is not a queue-pair count; every backend serves at least one pair")]
    ZeroQueues,

    #[error("the `{backend}` network backend does not use {option}")]
    UnsupportedOption {
        backend: VmNetworkBackend,
        option: &'static str,
    },

    #[error("the `{backend}` network backend requires {option}: {purpose}")]
    MissingOption {
        backend: VmNetworkBackend,
        option: &'static str,
        purpose: &'static str,
    },

    #[error("network interface name `{name}` is {length} bytes; the kernel accepts at most {max}")]
    InterfaceNameTooLong {
        name: String,
        length: usize,
        max: usize,
    },

    #[error("network interface name `{name}` must be non-empty and free of `/` and whitespace")]
    InvalidInterfaceName { name: String },

    #[error(
        "tap interface `{ifname}` does not exist; create it with \
         `helios vm net-setup --net-backend tap --net-ifname {ifname}`"
    )]
    TapInterfaceMissing { ifname: String },

    #[error(
        "the `tap` backend drives its queues through {VHOST_NET_DEVICE}, which this account \
         cannot open: {source}; provision it with `helios vm net-setup --net-backend tap`"
    )]
    VhostNetUnusable {
        #[source]
        source: std::io::Error,
    },

    #[error("failed to read {path}")]
    SysfsUnreadable {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("{path} holds `{raw}`, which is not a hexadecimal tun flag word")]
    TunFlagsUnparsable { path: PathBuf, raw: String },

    #[error(
        "tap interface `{ifname}` has tun_flags {flags:#06x}, but this request requires \
         IFF_MULTI_QUEUE={multi_queue}; use a separate tap provisioned with matching \
         --net-queues (1 for single-queue, greater than 1 for multi-queue)"
    )]
    TapQueueModeMismatch {
        ifname: String,
        flags: u32,
        multi_queue: bool,
    },

    #[error(
        "tap interface `{ifname}` is enslaved to `{actual}`, not the requested bridge `{expected}`"
    )]
    TapBridgeMismatch {
        ifname: String,
        actual: String,
        expected: String,
    },

    #[error(
        "tap interface `{ifname}` is not enslaved to any bridge, but --net-bridge {expected} was requested"
    )]
    TapNotBridged { ifname: String, expected: String },

    #[error(
        "socket_vmnet endpoint {path} is not a unix socket; start the daemon (see {NETWORKING_DOC})"
    )]
    SocketVmnetEndpointMissing { path: PathBuf },

    #[error(
        "socket_vmnet launcher `{name}` was not found; pass --socket-vmnet-client (see {NETWORKING_DOC})"
    )]
    SocketVmnetClientMissing { name: String },

    #[error(
        "the `{backend}` network backend needs root, or a QEMU binary carrying the \
         com.apple.vm.networking entitlement (see {NETWORKING_DOC})"
    )]
    VmnetPrivilegeMissing { backend: VmNetworkBackend },

    #[error("failed to inspect the code-signing entitlements of {path}")]
    EntitlementProbeFailed {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("QEMU binary `{name}` was not found")]
    QemuBinaryMissing { name: String },

    #[error("--net-pcap path {path} is not valid UTF-8, which QEMU object properties require")]
    PcapPathNotUtf8 { path: PathBuf },

    #[error(
        "--net-pcap cannot capture a netdev serving {queue_pairs} queue pairs: QEMU's netfilters \
         attach to a single-queue netdev only, and one that serves more rejects the filter with \
         `multiqueue is not supported`. Capture with --net-queues 1, or take the multi-queue \
         measurement without a capture"
    )]
    PcapOnMultiQueueNetdev { queue_pairs: u16 },
}

/// Failures of the privileged `net-setup` / `net-teardown` helpers.
#[derive(Debug, thiserror::Error)]
pub(crate) enum VmNetworkSetupError {
    #[error(transparent)]
    Network(#[from] VmNetworkError),

    #[error(
        "`net-setup` provisions the `tap` backend only; the `{backend}` backend is either \
         provisioned by QEMU itself or by an out-of-band daemon (see {NETWORKING_DOC})"
    )]
    UnsupportedBackend { backend: VmNetworkBackend },

    #[error("`net-setup` needs a {required} host, but this host is {actual}")]
    UnsupportedHost {
        required: HostPlatform,
        actual: HostPlatform,
    },

    #[error("failed to run `{command}`")]
    Spawn {
        command: String,
        #[source]
        source: std::io::Error,
    },

    #[error("`{command}` exited with {status}")]
    CommandFailed { command: String, status: ExitStatus },

    #[error(
        "could not determine the uplink interface from the host default route; pass --net-uplink"
    )]
    UplinkUnknown,

    #[error("failed to decode `ip -json route show default` output")]
    RouteDecode {
        #[source]
        source: serde_json::Error,
    },

    #[error("failed to read the dnsmasq pid file {path}")]
    PidFileUnreadable {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("dnsmasq pid file {path} holds `{raw}`, which is not a process id")]
    PidFileUnparsable { path: PathBuf, raw: String },

    #[error("bridge address {address} leaves no usable DHCP host range")]
    BridgeRangeEmpty { address: Ipv4Net },

    #[error("failed to feed the standard input of `{command}`")]
    StdinWrite {
        command: String,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to read the forwarding setting {path} of uplink `{interface}`")]
    ForwardingUnreadable {
        interface: String,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("{path} holds `{raw}`, which is not a forwarding setting")]
    ForwardingUnparsable { path: PathBuf, raw: String },

    #[error(
        "{path} records host state owned by uid {recorded}, not {requested}; run \
         `net-teardown` for this bridge first so the vhost-net ACL is restored cleanly"
    )]
    StateOwnerMismatch {
        path: PathBuf,
        recorded: u32,
        requested: u32,
    },

    #[error(
        "{path} records NAT uplink `{recorded}`, not `{requested}`; run `net-teardown` \
         for this bridge first so `{recorded}` forwarding is restored"
    )]
    StateUplinkMismatch {
        path: PathBuf,
        recorded: String,
        requested: String,
    },

    #[error(
        "{path} is missing, so the host state `net-setup` changed (the vhost-net ACL, the uplink \
         forwarding setting) cannot be restored; was `net-setup` run for this bridge?"
    )]
    StateMissing { path: PathBuf },

    #[error("failed to read the host state record {path}")]
    StateUnreadable {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to decode the host state record {path}")]
    StateUndecodable {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
}

/// Backend selection as it arrives from the command line.
#[derive(Debug, Clone, ClapArgs)]
pub(crate) struct VmNetworkArgs {
    /// Host-side packet path for the guest's virtio-net device.
    #[arg(long = "net-backend", value_enum)]
    pub(crate) backend: Option<VmNetworkBackend>,

    /// virtio-net queue pairs. Defaults to `--smp` on backends that can
    /// serve several, and to 1 on the backends that cannot.
    #[arg(long = "net-queues")]
    pub(crate) queues: Option<u16>,

    /// Host interface the backend attaches to.
    #[arg(long = "net-ifname")]
    pub(crate) ifname: Option<String>,

    /// Host bridge the tap interface is enslaved to.
    #[arg(long = "net-bridge")]
    pub(crate) bridge: Option<String>,

    /// `socket_vmnet` daemon endpoint.
    #[arg(long = "socket-vmnet-path")]
    pub(crate) socket_vmnet_path: Option<PathBuf>,

    /// `socket_vmnet` launcher QEMU is exec'd under.
    #[arg(long = "socket-vmnet-client")]
    pub(crate) socket_vmnet_client: Option<PathBuf>,

    /// virtio-net device property, `key=value`. Repeat for several.
    #[arg(long = "net-device-prop", value_name = "KEY=VALUE")]
    pub(crate) device_props: Vec<VirtioNetProperty>,

    /// Write every frame crossing the guest's virtio-net device to a
    /// pcap file, through QEMU's `filter-dump`. Both directions, on
    /// every backend: the capture sits between the device and the
    /// backend, so it records what the guest driver actually sent and
    /// received rather than what the host end saw.
    #[arg(long = "net-pcap", value_name = "PATH")]
    pub(crate) pcap: Option<PathBuf>,
}

/// Backend selection as it can be pinned in the inspector VM config file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct VmNetworkFile {
    #[serde(default)]
    pub(crate) backend: Option<VmNetworkBackend>,
    #[serde(default)]
    pub(crate) queues: Option<u16>,
    #[serde(default)]
    pub(crate) ifname: Option<String>,
    #[serde(default)]
    pub(crate) bridge: Option<String>,
    #[serde(default)]
    pub(crate) socket_vmnet_path: Option<PathBuf>,
    #[serde(default)]
    pub(crate) socket_vmnet_client: Option<PathBuf>,
    #[serde(default)]
    pub(crate) device_props: Vec<VirtioNetProperty>,
    #[serde(default)]
    pub(crate) pcap: Option<PathBuf>,
}

/// A resolved backend request: command line over config file, with the
/// backend's own defaults applied only where the caller stayed silent.
#[derive(Debug, Clone)]
pub(crate) struct VmNetwork {
    backend: VmNetworkBackend,
    queues: Option<u16>,
    ifname: Option<String>,
    bridge: Option<String>,
    socket_vmnet_path: Option<PathBuf>,
    socket_vmnet_client: Option<PathBuf>,
    device_props: Vec<VirtioNetProperty>,
    pcap: Option<PathBuf>,
}

impl VmNetwork {
    /// Exports the resolved network configuration back to [`VmNetworkFile`]
    /// so `hibernate-vm.json` preserves every option verbatim.
    pub(crate) fn to_file(&self) -> VmNetworkFile {
        VmNetworkFile {
            backend: Some(self.backend),
            queues: self.queues,
            ifname: self.ifname.clone(),
            bridge: self.bridge.clone(),
            socket_vmnet_path: self.socket_vmnet_path.clone(),
            socket_vmnet_client: self.socket_vmnet_client.clone(),
            device_props: self.device_props.clone(),
            pcap: self.pcap.clone(),
        }
    }

    /// Merges command-line arguments over config-file values.
    pub(crate) fn resolve(args: VmNetworkArgs, file: VmNetworkFile) -> Self {
        let device_props = if args.device_props.is_empty() {
            file.device_props
        } else {
            args.device_props
        };
        Self {
            backend: args.backend.or(file.backend).unwrap_or_default(),
            queues: args.queues.or(file.queues),
            ifname: args.ifname.or(file.ifname),
            bridge: args.bridge.or(file.bridge),
            socket_vmnet_path: args.socket_vmnet_path.or(file.socket_vmnet_path),
            socket_vmnet_client: args.socket_vmnet_client.or(file.socket_vmnet_client),
            device_props,
            pcap: args.pcap.or(file.pcap),
        }
    }

    /// Queue pairs this request resolves to, or why the backend cannot
    /// serve the requested count.
    pub(crate) fn queue_pairs(&self, smp: u16) -> Result<u16, VmNetworkError> {
        match self.queues {
            Some(0) => Err(VmNetworkError::ZeroQueues),
            Some(requested) if requested > 1 && !self.backend.supports_multi_queue() => {
                Err(VmNetworkError::UnsupportedQueueCount {
                    backend: self.backend,
                    requested,
                    reason: self
                        .backend
                        .single_queue_reason()
                        .expect("a single-queue backend always states its reason"),
                })
            }
            Some(requested) => Ok(requested),
            None if self.backend.supports_multi_queue() => Ok(smp.max(1)),
            None => Ok(1),
        }
    }

    fn socket_vmnet_path(&self) -> &Path {
        self.socket_vmnet_path
            .as_deref()
            .unwrap_or_else(|| Path::new(DEFAULT_SOCKET_VMNET_PATH))
    }

    fn socket_vmnet_client(&self) -> &Path {
        self.socket_vmnet_client
            .as_deref()
            .unwrap_or_else(|| Path::new(DEFAULT_SOCKET_VMNET_CLIENT))
    }

    fn require_ifname(&self, purpose: &'static str) -> Result<&str, VmNetworkError> {
        let ifname = self
            .ifname
            .as_deref()
            .ok_or(VmNetworkError::MissingOption {
                backend: self.backend,
                option: "--net-ifname",
                purpose,
            })?;
        validate_interface_name(ifname)?;
        Ok(ifname)
    }

    /// Rejects every option the selected backend does not consume, so a
    /// flag that would have been ignored is reported instead.
    fn reject_unused_options(&self) -> Result<(), VmNetworkError> {
        if matches!(self.backend.interface_name(), InterfaceNameUse::Rejected)
            && self.ifname.is_some()
        {
            return Err(VmNetworkError::UnsupportedOption {
                backend: self.backend,
                option: "--net-ifname",
            });
        }
        if !self.backend.uses_bridge() && self.bridge.is_some() {
            return Err(VmNetworkError::UnsupportedOption {
                backend: self.backend,
                option: "--net-bridge",
            });
        }
        if !self.backend.uses_socket_vmnet() {
            if self.socket_vmnet_path.is_some() {
                return Err(VmNetworkError::UnsupportedOption {
                    backend: self.backend,
                    option: "--socket-vmnet-path",
                });
            }
            if self.socket_vmnet_client.is_some() {
                return Err(VmNetworkError::UnsupportedOption {
                    backend: self.backend,
                    option: "--socket-vmnet-client",
                });
            }
        }
        Ok(())
    }

    fn check_host(&self, host: HostPlatform) -> Result<(), VmNetworkError> {
        match self.backend.required_host() {
            Some(required) if required != host => Err(VmNetworkError::UnsupportedHost {
                backend: self.backend,
                required,
                actual: host,
            }),
            _ => Ok(()),
        }
    }

    /// Turns the request into the QEMU arguments that realise it.
    ///
    /// Pure: every host-state check lives in [`Self::preflight`], so the
    /// rendering of every backend is unit-testable from either host.
    pub(crate) fn render(
        &self,
        profile: VmNetworkProfile,
        ring: VirtioDeviceProfile,
        smp: u16,
        host: HostPlatform,
    ) -> Result<QemuNetArgs, VmNetworkError> {
        self.check_host(host)?;
        self.reject_unused_options()?;
        let queue_pairs = self.queue_pairs(smp)?;

        let mut netdev = QemuOptions::new(self.backend.netdev_kind());
        netdev.set("id", NET_ID);
        let mut launcher = None;
        match self.backend {
            VmNetworkBackend::User => {}
            VmNetworkBackend::Tap => {
                let InterfaceNameUse::Required(purpose) = self.backend.interface_name() else {
                    unreachable!("the tap backend always requires an interface name")
                };
                netdev.set("ifname", self.require_ifname(purpose)?);
                // The inspector never lets QEMU run host scripts: the tap
                // is provisioned once by `net-setup` and outlives the VM.
                netdev.set("script", "no");
                netdev.set("downscript", "no");
                // vhost-net moves the packet copy into host kernel
                // threads; without it a multi-queue tap still funnels
                // every queue through the QEMU main loop.
                netdev.set("vhost", if self.uses_vhost() { "on" } else { "off" });
                if queue_pairs > 1 {
                    netdev.set("queues", queue_pairs);
                }
            }
            VmNetworkBackend::VmnetShared => {}
            VmNetworkBackend::VmnetBridged => {
                let InterfaceNameUse::Required(purpose) = self.backend.interface_name() else {
                    unreachable!("the vmnet-bridged backend always requires an interface name")
                };
                netdev.set("ifname", self.require_ifname(purpose)?);
            }
            VmNetworkBackend::SocketVmnet => {
                netdev.set("fd", SOCKET_VMNET_FD);
                launcher = Some(QemuLauncher {
                    program: self.socket_vmnet_client().to_path_buf(),
                    args: vec![self.socket_vmnet_path().to_string_lossy().into_owned()],
                });
            }
        }

        let mut device = QemuOptions::new(profile.device_model());
        device.set("netdev", NET_ID);
        if queue_pairs > 1 {
            device.set("mq", "on");
            // One MSI-X vector per queue, plus one for the control queue
            // and one for configuration changes.
            device.set("vectors", queue_pairs * 2 + 2);
        }
        for property in &self.device_props {
            if let Some(owner) = property.spec.owner {
                return Err(VmNetworkError::DerivedDeviceProperty {
                    name: property.name(),
                    owner,
                });
            }
            if device.contains(property.name()) {
                return Err(VmNetworkError::DuplicateDeviceProperty {
                    name: property.name(),
                });
            }
            device.set(property.name(), &property.value);
        }
        match profile {
            VmNetworkProfile::VirtioMmio => ring.apply(&mut device),
            VmNetworkProfile::VirtioPci => {
                // Guests never PXE-boot from virtio-net; suppressing the
                // default iPXE option ROM avoids requiring `efi-virtio.rom`
                // on hosts (such as ARM64 Linux) that do not ship it.
                device.set("romfile", "");
                ring.apply_pci(&mut device);
            }
        }

        // The dump filter sits on the netdev, so it records both
        // directions of the same wire the driver drives, whatever the
        // backend behind it is.
        let packet_dump = self
            .pcap
            .as_deref()
            .map(|path| {
                // QEMU attaches a netfilter to one queue only, and a
                // netdev with more rejects it outright, so a capture
                // asked for beside multiqueue has to be named here
                // rather than left to kill QEMU during bring-up.
                if queue_pairs > 1 {
                    return Err(VmNetworkError::PcapOnMultiQueueNetdev { queue_pairs });
                }
                let path = path
                    .to_str()
                    .ok_or_else(|| VmNetworkError::PcapPathNotUtf8 {
                        path: path.to_path_buf(),
                    })?;
                let mut object = QemuOptions::new("filter-dump");
                object.set("id", NET_DUMP_ID);
                object.set("netdev", NET_ID);
                object.set("file", path);
                object.set("maxlen", PCAP_SNAP_LEN);
                Ok(object.to_string())
            })
            .transpose()?;

        Ok(QemuNetArgs {
            launcher,
            netdev: netdev.to_string(),
            device: device.to_string(),
            packet_dump,
            backend: self.backend,
            queue_pairs,
        })
    }

    /// Checks the host state the rendered arguments depend on.
    ///
    /// Runs before the kernel build so a missing tap or an unreachable
    /// `socket_vmnet` daemon is reported in seconds rather than after a
    /// full rebuild.
    pub(crate) fn preflight(
        &self,
        qemu_bin: &Path,
        queue_pairs: u16,
    ) -> Result<(), VmNetworkError> {
        match self.backend {
            VmNetworkBackend::User => Ok(()),
            VmNetworkBackend::Tap => self.preflight_tap(queue_pairs),
            VmNetworkBackend::VmnetShared | VmNetworkBackend::VmnetBridged => {
                self.preflight_vmnet(qemu_bin)
            }
            VmNetworkBackend::SocketVmnet => {
                let endpoint = self.socket_vmnet_path();
                if !fs::metadata(endpoint).is_ok_and(|meta| meta.file_type().is_socket()) {
                    return Err(VmNetworkError::SocketVmnetEndpointMissing {
                        path: endpoint.to_path_buf(),
                    });
                }
                let client = self.socket_vmnet_client();
                resolve_program(client).ok_or_else(|| {
                    VmNetworkError::SocketVmnetClientMissing {
                        name: client.display().to_string(),
                    }
                })?;
                Ok(())
            }
        }
    }

    fn uses_vhost(&self) -> bool {
        self.pcap.is_none()
    }

    fn check_tap_vhost(&self, vhost: VhostNet) -> Result<(), VmNetworkError> {
        if self.uses_vhost() {
            vhost.require_usable()?;
        }
        Ok(())
    }

    fn preflight_tap(&self, queue_pairs: u16) -> Result<(), VmNetworkError> {
        let InterfaceNameUse::Required(purpose) = self.backend.interface_name() else {
            unreachable!("the tap backend always requires an interface name")
        };
        let ifname = self.require_ifname(purpose)?;
        if !interface_exists(ifname) {
            return Err(VmNetworkError::TapInterfaceMissing {
                ifname: ifname.to_owned(),
            });
        }
        // QEMU 8.2 does not fail cleanly when `vhost=on` cannot open the
        // device: it warns per queue and then trips an assertion in
        // `net_client_init1`, after the debug serial socket is expected
        // and before the guest prints a line. Refuse here with the fix.
        self.check_tap_vhost(VhostNet::probe())?;
        check_tap_queue_mode(ifname, read_tun_flags(ifname)?, queue_pairs > 1)?;
        if let Some(bridge) = &self.bridge {
            match interface_master(ifname)? {
                Some(actual) if actual == *bridge => {}
                Some(actual) => {
                    return Err(VmNetworkError::TapBridgeMismatch {
                        ifname: ifname.to_owned(),
                        actual,
                        expected: bridge.clone(),
                    });
                }
                None => {
                    return Err(VmNetworkError::TapNotBridged {
                        ifname: ifname.to_owned(),
                        expected: bridge.clone(),
                    });
                }
            }
        }
        Ok(())
    }

    /// vmnet needs either root or an entitled QEMU. Both are checkable, so
    /// neither is left for QEMU to discover after the kernel is built.
    fn preflight_vmnet(&self, qemu_bin: &Path) -> Result<(), VmNetworkError> {
        if is_root() {
            return Ok(());
        }
        let resolved =
            resolve_program(qemu_bin).ok_or_else(|| VmNetworkError::QemuBinaryMissing {
                name: qemu_bin.display().to_string(),
            })?;
        if has_vmnet_entitlement(&resolved)? {
            return Ok(());
        }
        Err(VmNetworkError::VmnetPrivilegeMissing {
            backend: self.backend,
        })
    }
}

/// A launcher QEMU is exec'd under, used by backends that hand QEMU a
/// pre-connected file descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QemuLauncher {
    program: PathBuf,
    args: Vec<String>,
}

/// The QEMU arguments realising a resolved backend request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QemuNetArgs {
    launcher: Option<QemuLauncher>,
    netdev: String,
    device: String,
    packet_dump: Option<String>,
    backend: VmNetworkBackend,
    queue_pairs: u16,
}

impl QemuNetArgs {
    /// Builds the process that will become QEMU, honouring a backend that
    /// requires a launcher.
    pub(crate) fn command(&self, qemu_bin: &Path) -> Command {
        match &self.launcher {
            Some(launcher) => {
                let mut command = Command::new(&launcher.program);
                command.args(&launcher.args);
                command.arg(qemu_bin);
                command
            }
            None => Command::new(qemu_bin),
        }
    }

    /// Appends the `-netdev`/`-device` pair to a QEMU command line.
    pub(crate) fn apply(&self, qemu: &mut Command) {
        qemu.arg("-netdev").arg(&self.netdev);
        if let Some(packet_dump) = &self.packet_dump {
            qemu.arg("-object").arg(packet_dump);
        }
        qemu.arg("-device").arg(&self.device);
    }

    pub(crate) fn queue_pairs(&self) -> u16 {
        self.queue_pairs
    }

    #[cfg(test)]
    fn netdev(&self) -> &str {
        &self.netdev
    }

    #[cfg(test)]
    fn device(&self) -> &str {
        &self.device
    }

    #[cfg(test)]
    fn launcher(&self) -> Option<&QemuLauncher> {
        self.launcher.as_ref()
    }

    #[cfg(test)]
    fn packet_dump(&self) -> Option<&str> {
        self.packet_dump.as_deref()
    }
}

impl fmt::Display for QemuNetArgs {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} backend, {} queue pair(s): -netdev {} -device {}",
            self.backend, self.queue_pairs, self.netdev, self.device
        )
    }
}

fn validate_interface_name(name: &str) -> Result<(), VmNetworkError> {
    if name.is_empty()
        || name.contains('/')
        || name.chars().any(char::is_whitespace)
        || name == "."
        || name == ".."
    {
        return Err(VmNetworkError::InvalidInterfaceName {
            name: name.to_owned(),
        });
    }
    if name.len() > MAX_INTERFACE_NAME_LEN {
        return Err(VmNetworkError::InterfaceNameTooLong {
            name: name.to_owned(),
            length: name.len(),
            max: MAX_INTERFACE_NAME_LEN,
        });
    }
    Ok(())
}

fn interface_path(ifname: &str) -> PathBuf {
    Path::new(SYSFS_NET_ROOT).join(ifname)
}

/// The vhost-net character device QEMU opens for every queue of a
/// `vhost=on` tap.
const VHOST_NET_DEVICE: &str = "/dev/vhost-net";

/// Whether this account can drive tap queues through vhost-net.
///
/// The probe opens the node the way QEMU does rather than testing for
/// its presence: the `vhost_net` module's udev rule creates it root:kvm
/// mode 0660, so an account outside that group (a CI runner, typically)
/// finds the path and still cannot use it.
#[derive(Debug)]
enum VhostNet {
    /// The node opens read-write.
    Usable,
    /// The node opened with an error other than "not found": the module
    /// is loaded but the node is not this account's to use.
    Unusable(std::io::Error),
    /// There is no node at all: the `vhost_net` module is not loaded.
    Missing,
}

impl VhostNet {
    fn probe() -> Self {
        Self::probe_path(Path::new(VHOST_NET_DEVICE))
    }

    fn probe_path(path: &Path) -> Self {
        match fs::OpenOptions::new().read(true).write(true).open(path) {
            Ok(_) => Self::Usable,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Self::Missing,
            Err(error) => Self::Unusable(error),
        }
    }

    fn require_usable(self) -> Result<(), VmNetworkError> {
        match self {
            Self::Usable => Ok(()),
            Self::Unusable(source) => Err(VmNetworkError::VhostNetUnusable { source }),
            Self::Missing => Err(VmNetworkError::VhostNetUnusable {
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            }),
        }
    }
}

fn interface_exists(ifname: &str) -> bool {
    interface_path(ifname).exists()
}

/// Reads `/sys/class/net/<if>/tun_flags`, the authoritative record of the
/// flags a tap device was created with.
fn read_tun_flags(ifname: &str) -> Result<u32, VmNetworkError> {
    let path = interface_path(ifname).join("tun_flags");
    let raw = fs::read_to_string(&path).map_err(|source| VmNetworkError::SysfsUnreadable {
        path: path.clone(),
        source,
    })?;
    let trimmed = raw.trim();
    let digits = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    u32::from_str_radix(digits, 16).map_err(|_| VmNetworkError::TunFlagsUnparsable {
        path,
        raw: trimmed.to_owned(),
    })
}

/// Name of the bridge an interface is enslaved to, if any.
fn interface_master(ifname: &str) -> Result<Option<String>, VmNetworkError> {
    let path = interface_path(ifname).join("master");
    match fs::read_link(&path) {
        Ok(target) => Ok(target
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(VmNetworkError::SysfsUnreadable { path, source }),
    }
}

fn is_root() -> bool {
    // SAFETY: `geteuid` reads process credentials and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// The uid/gid the tap device must be owned by for an unprivileged QEMU
/// to open it: the invoking user, even when the helper itself runs under
/// `sudo`.
fn invoking_credentials() -> (u32, u32) {
    let from_env = |name: &str| std::env::var(name).ok().and_then(|v| v.parse().ok());
    // SAFETY: `getuid` takes no pointers, reads the calling process's real
    // user ID from the kernel, and cannot fail.
    let uid = unsafe { libc::getuid() };
    // SAFETY: `getgid` takes no pointers, reads the calling process's real
    // group ID from the kernel, and cannot fail.
    let gid = unsafe { libc::getgid() };
    (
        from_env("SUDO_UID").unwrap_or(uid),
        from_env("SUDO_GID").unwrap_or(gid),
    )
}

/// Resolves a program name through `PATH`, or checks a given path exists.
fn resolve_program(program: &Path) -> Option<PathBuf> {
    if program.components().count() > 1 {
        return program.is_file().then(|| program.to_path_buf());
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|directory| directory.join(program))
        .find(|candidate| candidate.is_file())
}

/// Whether a code-signed binary carries `com.apple.vm.networking`, the
/// entitlement that lets an unprivileged process open a vmnet interface.
fn has_vmnet_entitlement(binary: &Path) -> Result<bool, VmNetworkError> {
    let output = Command::new("codesign")
        .arg("--display")
        .arg("--entitlements")
        .arg("-")
        .arg(binary)
        .output()
        .map_err(|source| VmNetworkError::EntitlementProbeFailed {
            path: binary.to_path_buf(),
            source,
        })?;
    // codesign writes the entitlement plist to stdout on newer releases
    // and to stderr on older ones; both are searched rather than guessing
    // which release is installed.
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    const ENTITLEMENT: &str = "com.apple.vm.networking";
    Ok(stdout.contains(ENTITLEMENT) || stderr.contains(ENTITLEMENT))
}

/// A privileged probe whose exit status decides whether a plan step runs.
///
/// Under `--dry-run` the probe is never executed; instead the printed step
/// names the condition so the caller sees which step is conditional without
/// running anything privileged.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StepCondition {
    description: String,
    probe: Box<PrivilegedCommand>,
}

/// One privileged host command the setup helpers print before running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PrivilegedCommand {
    program: String,
    args: Vec<String>,
    /// Bytes fed to the command's standard input, whose standard output
    /// is then discarded (`tee`, writing a root-owned file).
    stdin: Option<String>,
    /// Optional runtime condition checked before executing this step.
    condition: Option<StepCondition>,
    /// Process ID to wait for exit after this step succeeds (for example
    /// waiting for an old `dnsmasq` to release its socket before starting a
    /// replacement).
    wait_pid_exit: Option<u32>,
}

impl PrivilegedCommand {
    fn new<I, S>(program: &str, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            program: program.to_owned(),
            args: args.into_iter().map(Into::into).collect(),
            stdin: None,
            condition: None,
            wait_pid_exit: None,
        }
    }

    fn with_stdin(mut self, stdin: String) -> Self {
        self.stdin = Some(stdin);
        self
    }

    fn when(mut self, description: impl Into<String>, probe: PrivilegedCommand) -> Self {
        self.condition = Some(StepCondition {
            description: description.into(),
            probe: Box::new(probe),
        });
        self
    }

    fn waiting_for_pid_exit(mut self, pid: u32) -> Self {
        self.wait_pid_exit = Some(pid);
        self
    }

    /// The command as a user could retype it, including the `sudo` prefix
    /// the helper will add.
    fn display(&self, elevate: bool) -> String {
        let mut words = Vec::with_capacity(self.args.len() + 2);
        if elevate {
            words.push("sudo".to_owned());
        }
        words.push(self.program.clone());
        words.extend(self.args.iter().cloned());
        shell_words::join(words)
    }

    /// The command as printed by `--dry-run`, annotating any runtime
    /// condition that would be checked before executing it.
    fn display_dry_run(&self, elevate: bool) -> String {
        match &self.condition {
            Some(condition) => format!("{}  # {}", self.display(elevate), condition.description),
            None => self.display(elevate),
        }
    }

    fn build(&self, elevate: bool) -> Command {
        if elevate {
            let mut command = Command::new("sudo");
            command.arg(&self.program).args(&self.args);
            command
        } else {
            let mut command = Command::new(&self.program);
            command.args(&self.args);
            command
        }
    }

    /// Runs the command, failing on a non-zero exit status.
    fn run(&self, elevate: bool) -> Result<(), VmNetworkSetupError> {
        let status = self.status(elevate)?;
        if status.success() {
            Ok(())
        } else {
            Err(VmNetworkSetupError::CommandFailed {
                command: self.display(elevate),
                status,
            })
        }
    }

    /// Runs a silent probe whose stdout and stderr are discarded, returning
    /// its exit status without treating a non-zero exit as a failure.
    fn probe_status(&self, elevate: bool) -> Result<ExitStatus, VmNetworkSetupError> {
        let output = self
            .build(elevate)
            .output()
            .map_err(|source| VmNetworkSetupError::Spawn {
                command: self.display(elevate),
                source,
            })?;
        Ok(output.status)
    }

    /// Runs the command as a probe, returning its status instead of
    /// treating a non-zero exit as a failure.
    fn status(&self, elevate: bool) -> Result<ExitStatus, VmNetworkSetupError> {
        let spawn = |source| VmNetworkSetupError::Spawn {
            command: self.display(elevate),
            source,
        };
        let mut command = self.build(elevate);
        let Some(input) = &self.stdin else {
            return command.status().map_err(spawn);
        };
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .map_err(spawn)?;
        let mut stdin = child.stdin.take().expect("stdin was requested piped");
        let written = stdin.write_all(input.as_bytes());
        // Closing the pipe is what lets the command see end of input.
        drop(stdin);
        let status = child.wait().map_err(spawn)?;
        written.map_err(|source| VmNetworkSetupError::StdinWrite {
            command: self.display(elevate),
            source,
        })?;
        Ok(status)
    }

    /// Runs the command and captures stdout, for probes whose output the
    /// helper parses.
    fn output(&self, elevate: bool) -> Result<Vec<u8>, VmNetworkSetupError> {
        let output = self
            .build(elevate)
            .output()
            .map_err(|source| VmNetworkSetupError::Spawn {
                command: self.display(elevate),
                source,
            })?;
        if output.status.success() {
            Ok(output.stdout)
        } else {
            Err(VmNetworkSetupError::CommandFailed {
                command: self.display(elevate),
                status: output.status,
            })
        }
    }
}

/// Options of the privileged `net-setup` helper.
#[derive(Debug, Clone, ClapArgs)]
pub(crate) struct NetSetupCommand {
    #[command(flatten)]
    network: VmNetworkArgs,

    /// IPv4 address and prefix assigned to the bridge, and therefore the
    /// address the guest reaches the host on.
    #[arg(long = "net-bridge-address", default_value = "10.77.0.1/24")]
    bridge_address: Ipv4Net,

    /// Host interface masqueraded traffic leaves through. Defaults to the
    /// interface owning the host default route.
    #[arg(long = "net-uplink")]
    uplink: Option<String>,

    /// Skip the nftables masquerade rule and the IPv4 forwarding sysctl.
    #[arg(long = "net-no-nat", default_value_t = false)]
    no_nat: bool,

    /// Serve DHCP on the bridge with dnsmasq, so the guest's own DHCP
    /// client can lease an address the way it does under slirp.
    #[arg(long = "net-dhcp", default_value_t = false)]
    dhcp: bool,

    /// Print the privileged commands without running any of them.
    #[arg(long = "dry-run", default_value_t = false)]
    dry_run: bool,
}

/// Options of the privileged `net-teardown` helper.
#[derive(Debug, Clone, ClapArgs)]
pub(crate) struct NetTeardownCommand {
    #[command(flatten)]
    network: VmNetworkArgs,

    /// Print the privileged commands without running any of them.
    #[arg(long = "dry-run", default_value_t = false)]
    dry_run: bool,
}

/// Path of the pid file the optional dnsmasq responder writes.
fn dnsmasq_pid_file(bridge: &str) -> PathBuf {
    PathBuf::from("/var/run").join(format!("helios-dnsmasq-{bridge}.pid"))
}

/// The host state `net-setup` changes outside the interfaces it creates,
/// recorded for `net-teardown`. It lives beside the dnsmasq pid file, the
/// other record the two helpers share, and is written by a privileged
/// `tee` because `/var/run` is root's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct NetState {
    /// The account granted an ACL entry on [`VHOST_NET_DEVICE`].
    vhost_uid: u32,
    /// The forwarding setting of the NAT uplink before setup; `None` when
    /// `--net-no-nat` left forwarding alone.
    uplink: Option<UplinkForwarding>,
}

/// An interface's `forwarding` value as setup found it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct UplinkForwarding {
    interface: String,
    previous: u32,
}

/// Path of the [`NetState`] record of one bridge.
fn net_state_file(bridge: &str) -> PathBuf {
    PathBuf::from("/var/run").join(format!("helios-net-{bridge}.json"))
}

impl NetState {
    fn load(bridge: &str) -> Result<Self, VmNetworkSetupError> {
        let path = net_state_file(bridge);
        Self::load_optional_from(&path)?.ok_or(VmNetworkSetupError::StateMissing { path })
    }

    fn load_optional(bridge: &str) -> Result<Option<Self>, VmNetworkSetupError> {
        Self::load_optional_from(&net_state_file(bridge))
    }

    fn load_optional_from(path: &Path) -> Result<Option<Self>, VmNetworkSetupError> {
        let raw = match fs::read(path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(VmNetworkSetupError::StateUnreadable {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        serde_json::from_slice(&raw).map(Some).map_err(|source| {
            VmNetworkSetupError::StateUndecodable {
                path: path.to_path_buf(),
                source,
            }
        })
    }
}

/// Reconciles an existing [`NetState`] record (if any) with a new `net-setup`
/// invocation.
///
/// Returns `Ok(Some(state))` when the record on disk must be created or
/// updated, and `Ok(None)` when the existing record already preserves the
/// host's original state (for example `uplink.previous` before the first
/// `net-setup` enabled forwarding) and must not be overwritten.
fn reconcile_net_state(
    existing: Option<&NetState>,
    path: &Path,
    vhost_uid: u32,
    requested_uplink: Option<&UplinkForwarding>,
) -> Result<Option<NetState>, VmNetworkSetupError> {
    let Some(existing) = existing else {
        return Ok(Some(NetState {
            vhost_uid,
            uplink: requested_uplink.cloned(),
        }));
    };
    if existing.vhost_uid != vhost_uid {
        return Err(VmNetworkSetupError::StateOwnerMismatch {
            path: path.to_path_buf(),
            recorded: existing.vhost_uid,
            requested: vhost_uid,
        });
    }
    match (&existing.uplink, requested_uplink) {
        (Some(recorded), Some(requested)) if recorded.interface != requested.interface => {
            Err(VmNetworkSetupError::StateUplinkMismatch {
                path: path.to_path_buf(),
                recorded: recorded.interface.clone(),
                requested: requested.interface.clone(),
            })
        }
        // Preserve the recorded original forwarding value from before the
        // first `net-setup`; re-reading `/proc/sys` now would see `1`.
        (Some(_), _) | (None, None) => Ok(None),
        // First setup ran with `--net-no-nat` and left the uplink alone, so
        // the current value is still the host's original value.
        (None, Some(requested)) => Ok(Some(NetState {
            vhost_uid,
            uplink: Some(requested.clone()),
        })),
    }
}

/// The `sysctl` name of an interface's IPv4 `forwarding` setting. The
/// slash form keeps a dot inside an interface name (`eth0.100`) from
/// being read as a separator.
fn forwarding_sysctl(interface: &str) -> String {
    format!("net/ipv4/conf/{interface}/forwarding")
}

/// Reads the uplink's current `forwarding` value.
fn read_uplink_forwarding(interface: String) -> Result<UplinkForwarding, VmNetworkSetupError> {
    let path = Path::new("/proc/sys").join(forwarding_sysctl(&interface));
    let raw =
        fs::read_to_string(&path).map_err(|source| VmNetworkSetupError::ForwardingUnreadable {
            interface: interface.clone(),
            path: path.clone(),
            source,
        })?;
    let previous = raw
        .trim()
        .parse()
        .map_err(|_| VmNetworkSetupError::ForwardingUnparsable {
            path,
            raw: raw.trim().to_owned(),
        })?;
    Ok(UplinkForwarding {
        interface,
        previous,
    })
}

/// The NAT uplink and the forwarding value setup found on it; `None`
/// under `--net-no-nat`.
fn resolve_uplink(
    command: &NetSetupCommand,
) -> Result<Option<UplinkForwarding>, VmNetworkSetupError> {
    if command.no_nat {
        return Ok(None);
    }
    let interface = match &command.uplink {
        Some(uplink) => uplink.clone(),
        None => default_uplink()?,
    };
    validate_interface_name(&interface)?;
    read_uplink_forwarding(interface).map(Some)
}

/// The DHCP pool carved out of the bridge subnet: every host address
/// above the bridge's own, capped at [`DHCP_POOL_SIZE`].
fn dhcp_range(address: Ipv4Net) -> Result<(Ipv4Addr, Ipv4Addr), VmNetworkSetupError> {
    let mut hosts = address.hosts().filter(|host| *host > address.addr());
    let start = hosts
        .next()
        .ok_or(VmNetworkSetupError::BridgeRangeEmpty { address })?;
    let end = hosts.take(DHCP_POOL_SIZE - 1).last().unwrap_or(start);
    Ok((start, end))
}

/// The interface owning the host's default route.
#[derive(Debug, Deserialize)]
struct DefaultRoute {
    dev: String,
}

fn default_uplink() -> Result<String, VmNetworkSetupError> {
    let probe = PrivilegedCommand::new("ip", ["-json", "route", "show", "default"]);
    let stdout = probe.output(false)?;
    let routes: Vec<DefaultRoute> = serde_json::from_slice(&stdout)
        .map_err(|source| VmNetworkSetupError::RouteDecode { source })?;
    routes
        .into_iter()
        .map(|route| route.dev)
        .next()
        .ok_or(VmNetworkSetupError::UplinkUnknown)
}

/// The `tap` backend is the only one with host state to provision: vmnet
/// is opened by QEMU itself, and `socket_vmnet` is a launchd daemon whose
/// installation is outside this repository.
fn require_tap_backend(network: &VmNetwork) -> Result<(), VmNetworkSetupError> {
    if network.backend != VmNetworkBackend::Tap {
        return Err(VmNetworkSetupError::UnsupportedBackend {
            backend: network.backend,
        });
    }
    let host = HostPlatform::current();
    if host != HostPlatform::LINUX {
        return Err(VmNetworkSetupError::UnsupportedHost {
            required: HostPlatform::LINUX,
            actual: host,
        });
    }
    Ok(())
}

fn tap_names(network: &VmNetwork) -> Result<(String, String), VmNetworkSetupError> {
    let InterfaceNameUse::Required(purpose) = network.backend.interface_name() else {
        unreachable!("the tap backend always requires an interface name")
    };
    let ifname = network.require_ifname(purpose)?.to_owned();
    let bridge = network
        .bridge
        .clone()
        .ok_or(VmNetworkError::MissingOption {
            backend: VmNetworkBackend::Tap,
            option: "--net-bridge",
            purpose: "the host bridge the tap is enslaved to",
        })?;
    validate_interface_name(&bridge)?;
    Ok((ifname, bridge))
}

fn setup_tap_multi_queue(queues: Option<u16>) -> Result<bool, VmNetworkError> {
    match queues {
        Some(0) => Err(VmNetworkError::ZeroQueues),
        Some(1) => Ok(false),
        _ => Ok(true),
    }
}

fn check_tap_queue_mode(ifname: &str, flags: u32, multi_queue: bool) -> Result<(), VmNetworkError> {
    if (flags & IFF_MULTI_QUEUE != 0) != multi_queue {
        return Err(VmNetworkError::TapQueueModeMismatch {
            ifname: ifname.to_owned(),
            flags,
            multi_queue,
        });
    }
    Ok(())
}

/// The state of the bridge's managed `dnsmasq` process, probed from its pid
/// file without running any privileged command.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DnsmasqState {
    /// No pid file exists.
    Absent,
    /// A pid file exists, but its process is no longer running (or the pid was
    /// reused by a different program).
    StalePidFile,
    /// The recorded `dnsmasq` process is already running with the exact
    /// arguments this setup would pass.
    RunningMatching { pid: u32 },
    /// The recorded `dnsmasq` process is running with different arguments (for
    /// example a different `--dhcp-range`) and must be replaced.
    RunningDifferent { pid: u32 },
}

/// The state of the bridge's managed `dnsmasq` process as seen by teardown.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DnsmasqTeardown {
    /// The pid file names a live `dnsmasq` process that must be signalled.
    Running { pid: u32 },
    /// The pid file is stale and only needs to be removed.
    Stale,
}

/// Unprivileged snapshot of host state read before building a setup plan.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TapSetupHostState {
    bridge_exists: bool,
    tap_exists: bool,
    dnsmasq: DnsmasqState,
}

/// Unprivileged snapshot of host state read before building a teardown plan.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TapTeardownHostState {
    dnsmasq: Option<DnsmasqTeardown>,
    tap_exists: bool,
    bridge_exists: bool,
    vhost_node_present: bool,
}

fn dnsmasq_args(
    bridge: &str,
    bridge_address: Ipv4Net,
    pid_file: &Path,
) -> Result<Vec<String>, VmNetworkSetupError> {
    let (start, end) = dhcp_range(bridge_address)?;
    let netmask = Ipv4Addr::from(u32::MAX << (32 - bridge_address.prefix_len()));
    Ok(vec![
        "--conf-file=/dev/null".to_owned(),
        "--no-hosts".to_owned(),
        "--bind-interfaces".to_owned(),
        "--except-interface=lo".to_owned(),
        format!("--interface={bridge}"),
        "--dhcp-authoritative".to_owned(),
        format!("--dhcp-range={start},{end},{netmask},{DHCP_LEASE_TIME}"),
        format!("--pid-file={}", pid_file.display()),
    ])
}

fn read_pid_file(pid_file: &Path) -> Result<Option<u32>, VmNetworkSetupError> {
    let raw = match fs::read_to_string(pid_file) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(VmNetworkSetupError::PidFileUnreadable {
                path: pid_file.to_path_buf(),
                source,
            });
        }
    };
    let pid = raw
        .trim()
        .parse::<u32>()
        .map_err(|_| VmNetworkSetupError::PidFileUnparsable {
            path: pid_file.to_path_buf(),
            raw: raw.trim().to_owned(),
        })?;
    Ok(Some(pid))
}

fn process_exists(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` checks process existence without sending a signal,
    // takes scalar integers only, and reports errors through `errno`.
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    // `EPERM` means the process exists under another uid (for example root
    // running `dnsmasq` while the inspector runs unprivileged).
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn wait_for_process_exit(pid: u32) {
    // Wait up to 5 s after SIGTERM so an old `dnsmasq` releases its UDP/TCP
    // bindings before the replacement starts.
    const TIMEOUT: Duration = Duration::from_secs(5);
    const POLL_INTERVAL: Duration = Duration::from_millis(20);
    let deadline = Instant::now() + TIMEOUT;
    while process_exists(pid) && Instant::now() < deadline {
        std::thread::sleep(POLL_INTERVAL);
    }
}

fn parse_proc_cmdline(cmdline: &[u8]) -> Vec<String> {
    let mut parts: Vec<String> = cmdline
        .split(|&byte| byte == 0)
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect();
    if parts.last().is_some_and(String::is_empty) {
        parts.pop();
    }
    parts
}

fn is_dnsmasq_argv(argv: &[String]) -> bool {
    argv.first()
        .and_then(|program| Path::new(program).file_name())
        == Some(OsStr::new("dnsmasq"))
}

fn classify_dnsmasq_cmdline(pid: u32, cmdline: &[u8], expected_args: &[String]) -> DnsmasqState {
    let argv = parse_proc_cmdline(cmdline);
    if !is_dnsmasq_argv(&argv) {
        return DnsmasqState::StalePidFile;
    }
    if &argv[1..] == expected_args {
        DnsmasqState::RunningMatching { pid }
    } else {
        DnsmasqState::RunningDifferent { pid }
    }
}

fn probe_dnsmasq(
    pid_file: &Path,
    expected_args: &[String],
) -> Result<DnsmasqState, VmNetworkSetupError> {
    let Some(pid) = read_pid_file(pid_file)? else {
        return Ok(DnsmasqState::Absent);
    };
    #[cfg(target_os = "linux")]
    {
        match fs::read(format!("/proc/{pid}/cmdline")) {
            Ok(cmdline) => return Ok(classify_dnsmasq_cmdline(pid, &cmdline, expected_args)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(DnsmasqState::StalePidFile);
            }
            // Under a hardened `/proc` mount (`hidepid=2`), fall back to
            // checking whether the recorded pid is still alive.
            Err(_) => {}
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = expected_args;
    if process_exists(pid) {
        Ok(DnsmasqState::RunningMatching { pid })
    } else {
        Ok(DnsmasqState::StalePidFile)
    }
}

fn probe_dnsmasq_for_teardown(
    pid_file: &Path,
) -> Result<Option<DnsmasqTeardown>, VmNetworkSetupError> {
    let Some(pid) = read_pid_file(pid_file)? else {
        return Ok(None);
    };
    #[cfg(target_os = "linux")]
    {
        match fs::read(format!("/proc/{pid}/cmdline")) {
            Ok(cmdline) => {
                let argv = parse_proc_cmdline(&cmdline);
                return Ok(Some(if is_dnsmasq_argv(&argv) {
                    DnsmasqTeardown::Running { pid }
                } else {
                    DnsmasqTeardown::Stale
                }));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Some(DnsmasqTeardown::Stale));
            }
            Err(_) => {}
        }
    }
    Ok(Some(if process_exists(pid) {
        DnsmasqTeardown::Running { pid }
    } else {
        DnsmasqTeardown::Stale
    }))
}

impl TapSetupHostState {
    fn probe(
        command: &NetSetupCommand,
        ifname: &str,
        bridge: &str,
    ) -> Result<Self, VmNetworkSetupError> {
        let dnsmasq = if command.dhcp {
            let pid_file = dnsmasq_pid_file(bridge);
            let expected_args = dnsmasq_args(bridge, command.bridge_address, &pid_file)?;
            probe_dnsmasq(&pid_file, &expected_args)?
        } else {
            DnsmasqState::Absent
        };
        Ok(Self {
            bridge_exists: interface_exists(bridge),
            tap_exists: interface_exists(ifname),
            dnsmasq,
        })
    }
}

impl TapTeardownHostState {
    fn probe(ifname: &str, bridge: &str) -> Result<Self, VmNetworkSetupError> {
        Ok(Self {
            dnsmasq: probe_dnsmasq_for_teardown(&dnsmasq_pid_file(bridge))?,
            tap_exists: interface_exists(ifname),
            bridge_exists: interface_exists(bridge),
            vhost_node_present: Path::new(VHOST_NET_DEVICE).exists(),
        })
    }
}

/// Builds the privileged plan that provisions the requested tap queue mode.
fn tap_setup_plan(
    command: &NetSetupCommand,
    ifname: &str,
    bridge: &str,
    (uid, gid): (u32, u32),
    uplink: Option<&UplinkForwarding>,
    state_update: Option<&NetState>,
    host: &TapSetupHostState,
) -> Result<Vec<PrivilegedCommand>, VmNetworkSetupError> {
    let multi_queue = setup_tap_multi_queue(command.network.queues)?;
    let mut plan = Vec::new();
    // The record comes first when created or updated, so a setup that fails
    // part way is still undone by `net-teardown`. On an idempotent re-run the
    // existing record is left untouched so its original `previous` values stay
    // intact.
    if let Some(state) = state_update {
        plan.push(
            PrivilegedCommand::new("tee", [net_state_file(bridge).display().to_string()])
                .with_stdin(
                    serde_json::to_string(state).expect("a plain struct serialises to JSON"),
                ),
        );
    }
    // The queues are served by vhost-net threads, so the node has to be
    // this account's to open, the same way the tap below is created
    // owned by it. The steps are unconditional because a probe cannot
    // be trusted here: udev keeps a static node for the device before
    // the module is loaded, the first open autoloads the module, and the
    // device event that follows re-applies udev's root:kvm 0660 rule
    // over anything done to the node earlier. Loading the module first
    // and letting udev finish with the event makes the ACL the last
    // word. An ACL entry for the one account, not a mode change, so no
    // other local user gains the in-kernel vhost backend; `setfacl` takes
    // the numeric uid, so no user-name lookup is involved.
    plan.push(PrivilegedCommand::new("modprobe", ["vhost_net"]));
    plan.push(PrivilegedCommand::new("udevadm", ["settle"]));
    plan.push(PrivilegedCommand::new(
        "setfacl",
        [
            "-m".to_owned(),
            format!("u:{uid}:rw"),
            VHOST_NET_DEVICE.to_owned(),
        ],
    ));
    if !host.bridge_exists {
        plan.push(PrivilegedCommand::new(
            "ip",
            ["link", "add", bridge, "type", "bridge"],
        ));
    }
    plan.push(PrivilegedCommand::new("ip", ["link", "set", bridge, "up"]));
    plan.push(PrivilegedCommand::new(
        "ip",
        [
            "addr",
            "replace",
            &command.bridge_address.to_string(),
            "dev",
            bridge,
        ],
    ));
    if !host.tap_exists {
        let uid = uid.to_string();
        let gid = gid.to_string();
        let mut args = vec!["tuntap", "add", "dev", ifname, "mode", "tap"];
        if multi_queue {
            args.push("multi_queue");
        }
        args.extend(["user", &uid, "group", &gid]);
        plan.push(PrivilegedCommand::new("ip", args));
    }
    plan.push(PrivilegedCommand::new(
        "ip",
        ["link", "set", ifname, "master", bridge],
    ));
    plan.push(PrivilegedCommand::new("ip", ["link", "set", ifname, "up"]));
    if let Some(UplinkForwarding {
        interface: uplink, ..
    }) = uplink
    {
        // IPv4 `forwarding` is a per-interface setting that governs the
        // packets received on that interface (kernel
        // `Documentation/networking/ip-sysctl.rst`, `conf/interface/*`
        // `forwarding`; `ip_route_input_slow` in `net/ipv4/route.c`
        // consults the ingress device only). A guest's packets arrive on
        // the bridge and the replies arrive on the uplink, so those two
        // interfaces are enabled and nothing else: `net.ipv4.ip_forward`
        // would turn on every interface of the host.
        for interface in [bridge, uplink.as_str()] {
            plan.push(PrivilegedCommand::new(
                "sysctl",
                [
                    "-w".to_owned(),
                    format!("{}=1", forwarding_sysctl(interface)),
                ],
            ));
        }
        plan.push(PrivilegedCommand::new(
            "nft",
            ["add", "table", "inet", NAT_TABLE],
        ));
        plan.push(PrivilegedCommand::new(
            "nft",
            [
                "add",
                "chain",
                "inet",
                NAT_TABLE,
                "postrouting",
                "{ type nat hook postrouting priority srcnat ; }",
            ],
        ));
        // Flushing Helios's dedicated `postrouting` chain before adding the
        // masquerade rule makes re-runs idempotent (one rule, never duplicates,
        // and no stale rule if `--net-bridge-address` changed).
        plan.push(PrivilegedCommand::new(
            "nft",
            ["flush", "chain", "inet", NAT_TABLE, "postrouting"],
        ));
        plan.push(PrivilegedCommand::new(
            "nft",
            [
                "add",
                "rule",
                "inet",
                NAT_TABLE,
                "postrouting",
                "ip",
                "saddr",
                &command.bridge_address.trunc().to_string(),
                "oifname",
                uplink,
                "masquerade",
            ],
        ));
    }
    if command.dhcp {
        let pid_file = dnsmasq_pid_file(bridge);
        let args = dnsmasq_args(bridge, command.bridge_address, &pid_file)?;
        match host.dnsmasq {
            DnsmasqState::RunningMatching { .. } => {}
            DnsmasqState::Absent => {
                plan.push(PrivilegedCommand::new("dnsmasq", args));
            }
            DnsmasqState::StalePidFile => {
                plan.push(PrivilegedCommand::new(
                    "rm",
                    ["-f".to_owned(), pid_file.display().to_string()],
                ));
                plan.push(PrivilegedCommand::new("dnsmasq", args));
            }
            DnsmasqState::RunningDifferent { pid } => {
                plan.push(
                    PrivilegedCommand::new("kill", [pid.to_string()]).waiting_for_pid_exit(pid),
                );
                plan.push(PrivilegedCommand::new(
                    "rm",
                    ["-f".to_owned(), pid_file.display().to_string()],
                ));
                plan.push(PrivilegedCommand::new("dnsmasq", args));
            }
        }
    }
    Ok(plan)
}

fn tap_teardown_plan(
    ifname: &str,
    bridge: &str,
    state: &NetState,
    host: &TapTeardownHostState,
) -> Vec<PrivilegedCommand> {
    let mut plan = Vec::new();
    let pid_file = dnsmasq_pid_file(bridge);
    match host.dnsmasq {
        Some(DnsmasqTeardown::Running { pid }) => {
            plan.push(PrivilegedCommand::new("kill", [pid.to_string()]));
            plan.push(PrivilegedCommand::new(
                "rm",
                ["-f".to_owned(), pid_file.display().to_string()],
            ));
        }
        Some(DnsmasqTeardown::Stale) => {
            plan.push(PrivilegedCommand::new(
                "rm",
                ["-f".to_owned(), pid_file.display().to_string()],
            ));
        }
        None => {}
    }
    // Checking whether the table exists requires privileges (`nft list table`),
    // so the probe is attached to the step rather than run while building the
    // plan; `--dry-run` prints the condition without executing anything.
    plan.push(
        PrivilegedCommand::new("nft", ["delete", "table", "inet", NAT_TABLE]).when(
            format!("if nft table inet {NAT_TABLE} exists"),
            PrivilegedCommand::new("nft", ["list", "table", "inet", NAT_TABLE]),
        ),
    );
    if host.tap_exists {
        plan.push(PrivilegedCommand::new("ip", ["link", "del", ifname]));
    }
    if host.bridge_exists {
        plan.push(PrivilegedCommand::new("ip", ["link", "del", bridge]));
    }
    plan.extend(restore_host_state(bridge, state, host.vhost_node_present));
    plan
}

/// The steps that give back what [`NetState`] recorded and then drop the
/// record.
fn restore_host_state(
    bridge: &str,
    state: &NetState,
    vhost_node_present: bool,
) -> Vec<PrivilegedCommand> {
    let mut plan = Vec::new();
    // The bridge's own forwarding setting went with the bridge; the
    // uplink is the host's, so it gets back the value setup found.
    if let Some(uplink) = &state.uplink {
        plan.push(PrivilegedCommand::new(
            "sysctl",
            [
                "-w".to_owned(),
                format!(
                    "{}={}",
                    forwarding_sysctl(&uplink.interface),
                    uplink.previous
                ),
            ],
        ));
    }
    // When the module was unloaded since, the node is gone and udev
    // recreates it without the entry.
    if vhost_node_present {
        plan.push(PrivilegedCommand::new(
            "setfacl",
            [
                "-x".to_owned(),
                format!("u:{}", state.vhost_uid),
                VHOST_NET_DEVICE.to_owned(),
            ],
        ));
    }
    plan.push(PrivilegedCommand::new(
        "rm",
        [
            "-f".to_owned(),
            net_state_file(bridge).display().to_string(),
        ],
    ));
    plan
}

fn execute_plan(
    plan: &[PrivilegedCommand],
    elevate: bool,
    dry_run: bool,
) -> Result<(), VmNetworkSetupError> {
    for step in plan {
        if dry_run {
            println!("{} {}", style("+").cyan(), step.display_dry_run(elevate));
            continue;
        }
        if let Some(condition) = &step.condition
            && !condition.probe.probe_status(elevate)?.success()
        {
            continue;
        }
        println!("{} {}", style("+").cyan(), step.display(elevate));
        step.run(elevate)?;
        if let Some(pid) = step.wait_pid_exit {
            wait_for_process_exit(pid);
        }
    }
    Ok(())
}

/// Provisions the host state a backend needs.
pub(crate) fn run_setup(command: NetSetupCommand) -> Result<(), VmNetworkSetupError> {
    let network = VmNetwork::resolve(command.network.clone(), VmNetworkFile::default());
    require_tap_backend(&network)?;
    let (ifname, bridge) = tap_names(&network)?;
    let multi_queue = setup_tap_multi_queue(network.queues)?;
    if interface_exists(&ifname) {
        check_tap_queue_mode(&ifname, read_tun_flags(&ifname)?, multi_queue)?;
    }
    let elevate = !is_root();
    let credentials = invoking_credentials();
    let existing_state = NetState::load_optional(&bridge)?;
    let uplink = resolve_uplink(&command)?;
    let state_update = reconcile_net_state(
        existing_state.as_ref(),
        &net_state_file(&bridge),
        credentials.0,
        uplink.as_ref(),
    )?;
    let host = TapSetupHostState::probe(&command, &ifname, &bridge)?;
    let plan = tap_setup_plan(
        &command,
        &ifname,
        &bridge,
        credentials,
        uplink.as_ref(),
        state_update.as_ref(),
        &host,
    )?;
    execute_plan(&plan, elevate, command.dry_run)?;
    if command.dry_run {
        return Ok(());
    }

    // Proven the same way QEMU will use it, so a module that loaded
    // without creating the node, or a udev rule that still won over the
    // chmod, fails here and not as a QEMU assertion after the kernel
    // build.
    VhostNet::probe().require_usable()?;

    // QEMU's TUNSETIFF must match the tap's IFF_MULTI_QUEUE mode,
    // including a single-queue capture. Prove the requested flag
    // rather than assuming the setup commands established it.
    let flags = read_tun_flags(&ifname)?;
    check_tap_queue_mode(&ifname, flags, multi_queue)?;
    println!(
        "{} tap {ifname} on bridge {bridge} has IFF_MULTI_QUEUE={multi_queue} \
         (tun_flags {flags:#06x}); guests reach the host at {}",
        style("ready").green(),
        command.bridge_address.addr(),
    );
    Ok(())
}

/// Removes the host state `net-setup` provisioned.
pub(crate) fn run_teardown(command: NetTeardownCommand) -> Result<(), VmNetworkSetupError> {
    let network = VmNetwork::resolve(command.network.clone(), VmNetworkFile::default());
    require_tap_backend(&network)?;
    let (ifname, bridge) = tap_names(&network)?;
    let elevate = !is_root();
    let state = NetState::load(&bridge)?;
    let host = TapTeardownHostState::probe(&ifname, &bridge)?;
    let plan = tap_teardown_plan(&ifname, &bridge, &state, &host);
    execute_plan(&plan, elevate, command.dry_run)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use super::*;
    use crate::vm::{VirtioCompletionOrder, VirtioPlatformAccess, VirtioRingLayout};

    fn request(backend: VmNetworkBackend) -> VmNetwork {
        VmNetwork {
            backend,
            queues: None,
            ifname: None,
            bridge: None,
            socket_vmnet_path: None,
            socket_vmnet_client: None,
            device_props: Vec::new(),
            pcap: None,
        }
    }

    fn split_ring() -> VirtioDeviceProfile {
        VirtioDeviceProfile::default()
    }

    #[test]
    fn user_backend_renders_a_single_queue_slirp_path() {
        let rendered = request(VmNetworkBackend::User)
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                4,
                HostPlatform::LINUX,
            )
            .expect("the user backend renders on every host");
        assert_eq!(rendered.netdev(), "user,id=net0");
        assert_eq!(rendered.device(), "virtio-net-pci,netdev=net0,romfile=");
        assert_eq!(rendered.queue_pairs(), 1);
        assert!(rendered.launcher().is_none());
    }

    /// The packet capture attaches to the netdev, so it records both
    /// directions of the wire the guest driver drives, on any backend.
    #[test]
    fn a_packet_capture_attaches_a_dump_filter_to_the_netdev() {
        let mut network = request(VmNetworkBackend::User);
        network.pcap = Some(PathBuf::from("/tmp/helios.pcap"));
        let rendered = network
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                1,
                HostPlatform::MACOS,
            )
            .expect("a capture renders on every backend");
        assert_eq!(
            rendered.packet_dump(),
            Some("filter-dump,id=netdump0,netdev=net0,file=/tmp/helios.pcap,maxlen=65550")
        );
    }

    /// QEMU's netfilters attach to a single-queue netdev only: asked to
    /// dump a multi-queue one it answers `multiqueue is not supported`
    /// and exits before the guest boots, which is a bring-up failure
    /// with nothing in it naming the capture. The combination is
    /// refused here instead, the way every other combination a backend
    /// cannot satisfy is.
    #[test]
    fn a_capture_is_refused_on_a_multi_queue_netdev() {
        let mut network = request(VmNetworkBackend::Tap);
        network.ifname = Some("helios0".to_owned());
        network.queues = Some(4);
        network.pcap = Some(PathBuf::from("/tmp/helios.pcap"));

        let error = network
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                4,
                HostPlatform::LINUX,
            )
            .expect_err("a capture cannot be attached to a multi-queue netdev");

        assert!(
            matches!(
                error,
                VmNetworkError::PcapOnMultiQueueNetdev { queue_pairs: 4 }
            ),
            "the failure must name the queue pairs that make the capture impossible, got {error}"
        );
    }

    #[test]
    fn without_a_capture_path_no_dump_filter_is_rendered() {
        let rendered = request(VmNetworkBackend::User)
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                1,
                HostPlatform::MACOS,
            )
            .expect("the user backend renders on every host");
        assert_eq!(rendered.packet_dump(), None);
    }

    #[test]
    fn user_backend_rejects_multi_queue_instead_of_downgrading() {
        let mut network = request(VmNetworkBackend::User);
        network.queues = Some(4);
        let error = network
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                4,
                HostPlatform::LINUX,
            )
            .expect_err("slirp cannot serve four queue pairs");
        assert!(matches!(
            error,
            VmNetworkError::UnsupportedQueueCount {
                backend: VmNetworkBackend::User,
                requested: 4,
                ..
            }
        ));
    }

    #[test]
    fn tap_backend_defaults_its_queue_count_to_smp() {
        let mut network = request(VmNetworkBackend::Tap);
        network.ifname = Some("helios0".to_owned());
        let rendered = network
            .render(
                VmNetworkProfile::VirtioMmio,
                split_ring(),
                8,
                HostPlatform::LINUX,
            )
            .expect("a named tap renders on Linux");
        assert_eq!(
            rendered.netdev(),
            "tap,id=net0,ifname=helios0,script=no,downscript=no,vhost=on,queues=8"
        );
        assert_eq!(
            rendered.device(),
            "virtio-net-device,netdev=net0,mq=on,vectors=18"
        );
        assert_eq!(rendered.queue_pairs(), 8);
    }

    #[test]
    fn tap_backend_with_one_queue_omits_the_multiqueue_options() {
        let mut network = request(VmNetworkBackend::Tap);
        network.ifname = Some("helios0".to_owned());
        network.queues = Some(1);
        let rendered = network
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                4,
                HostPlatform::LINUX,
            )
            .expect("a single-queue tap renders");
        assert_eq!(
            rendered.netdev(),
            "tap,id=net0,ifname=helios0,script=no,downscript=no,vhost=on"
        );
        assert_eq!(rendered.device(), "virtio-net-pci,netdev=net0,romfile=");
        network.pcap = Some(PathBuf::from("/tmp/helios.pcap"));
        let capture = network
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                4,
                HostPlatform::LINUX,
            )
            .expect("a TAP capture uses the userspace datapath");
        assert_eq!(
            capture.netdev(),
            "tap,id=net0,ifname=helios0,script=no,downscript=no,vhost=off"
        );
        assert_eq!(capture.queue_pairs(), 1);
        assert_eq!(capture.device(), "virtio-net-pci,netdev=net0,romfile=");
        assert!(capture.packet_dump().is_some());
    }

    #[test]
    fn tap_queue_mode_validation_rejects_both_mismatch_directions() {
        for flags in [0x1002, 0x1002 | IFF_MULTI_QUEUE] {
            for multi_queue in [false, true] {
                let result = check_tap_queue_mode("helios0", flags, multi_queue);
                if (flags & IFF_MULTI_QUEUE != 0) == multi_queue {
                    assert!(result.is_ok());
                } else {
                    assert!(matches!(
                        result,
                        Err(VmNetworkError::TapQueueModeMismatch { .. })
                    ));
                }
            }
        }
    }

    #[test]
    fn tap_backend_requires_an_interface_name() {
        let error = request(VmNetworkBackend::Tap)
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                4,
                HostPlatform::LINUX,
            )
            .expect_err("a tap without a name cannot be attached");
        assert!(matches!(
            error,
            VmNetworkError::MissingOption {
                backend: VmNetworkBackend::Tap,
                option: "--net-ifname",
                ..
            }
        ));
    }

    #[test]
    fn tap_backend_rejects_an_over_long_interface_name() {
        let mut network = request(VmNetworkBackend::Tap);
        network.ifname = Some("helios-interface-0".to_owned());
        let error = network
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                4,
                HostPlatform::LINUX,
            )
            .expect_err("IFNAMSIZ bounds the interface name");
        assert!(matches!(
            error,
            VmNetworkError::InterfaceNameTooLong { max: 15, .. }
        ));
    }

    #[test]
    fn tap_backend_is_rejected_on_macos() {
        let mut network = request(VmNetworkBackend::Tap);
        network.ifname = Some("helios0".to_owned());
        let error = network
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                4,
                HostPlatform::MACOS,
            )
            .expect_err("there is no tap netdev on macOS");
        assert!(matches!(
            error,
            VmNetworkError::UnsupportedHost {
                backend: VmNetworkBackend::Tap,
                ..
            }
        ));
    }

    #[test]
    fn vmnet_shared_renders_without_an_interface_name() {
        let rendered = request(VmNetworkBackend::VmnetShared)
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                4,
                HostPlatform::MACOS,
            )
            .expect("vmnet-shared renders on macOS");
        assert_eq!(rendered.netdev(), "vmnet-shared,id=net0");
        assert_eq!(rendered.device(), "virtio-net-pci,netdev=net0,romfile=");
        assert_eq!(rendered.queue_pairs(), 1);
    }

    #[test]
    fn vmnet_shared_rejects_an_interface_name() {
        let mut network = request(VmNetworkBackend::VmnetShared);
        network.ifname = Some("en0".to_owned());
        let error = network
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                4,
                HostPlatform::MACOS,
            )
            .expect_err("vmnet-shared has no host interface to name");
        assert!(matches!(
            error,
            VmNetworkError::UnsupportedOption {
                backend: VmNetworkBackend::VmnetShared,
                option: "--net-ifname",
            }
        ));
    }

    #[test]
    fn vmnet_bridged_names_the_host_interface() {
        let mut network = request(VmNetworkBackend::VmnetBridged);
        network.ifname = Some("en0".to_owned());
        let rendered = network
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                4,
                HostPlatform::MACOS,
            )
            .expect("vmnet-bridged renders on macOS");
        assert_eq!(rendered.netdev(), "vmnet-bridged,id=net0,ifname=en0");
    }

    #[test]
    fn vmnet_backends_are_rejected_on_linux() {
        for backend in [
            VmNetworkBackend::VmnetShared,
            VmNetworkBackend::VmnetBridged,
            VmNetworkBackend::SocketVmnet,
        ] {
            let mut network = request(backend);
            if backend == VmNetworkBackend::VmnetBridged {
                network.ifname = Some("en0".to_owned());
            }
            let error = network
                .render(
                    VmNetworkProfile::VirtioPci,
                    split_ring(),
                    4,
                    HostPlatform::LINUX,
                )
                .expect_err("vmnet only exists on macOS");
            assert!(matches!(error, VmNetworkError::UnsupportedHost { .. }));
        }
    }

    #[test]
    fn socket_vmnet_execs_qemu_under_its_client() {
        let rendered = request(VmNetworkBackend::SocketVmnet)
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                4,
                HostPlatform::MACOS,
            )
            .expect("socket-vmnet renders on macOS");
        assert_eq!(rendered.netdev(), "socket,id=net0,fd=3");
        let launcher = rendered
            .launcher()
            .expect("socket-vmnet execs QEMU under its client");
        assert_eq!(launcher.program, Path::new(DEFAULT_SOCKET_VMNET_CLIENT));
        assert_eq!(launcher.args, vec![DEFAULT_SOCKET_VMNET_PATH.to_owned()]);
    }

    #[test]
    fn socket_vmnet_options_are_rejected_on_other_backends() {
        let mut network = request(VmNetworkBackend::User);
        network.socket_vmnet_path = Some(PathBuf::from("/tmp/socket_vmnet"));
        let error = network
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                4,
                HostPlatform::LINUX,
            )
            .expect_err("slirp has no socket_vmnet endpoint");
        assert!(matches!(
            error,
            VmNetworkError::UnsupportedOption {
                option: "--socket-vmnet-path",
                ..
            }
        ));
    }

    #[test]
    fn bridge_is_rejected_outside_the_tap_backend() {
        let mut network = request(VmNetworkBackend::VmnetShared);
        network.bridge = Some("helios-br0".to_owned());
        let error = network
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                4,
                HostPlatform::MACOS,
            )
            .expect_err("only the tap backend is enslaved to a bridge");
        assert!(matches!(
            error,
            VmNetworkError::UnsupportedOption {
                option: "--net-bridge",
                ..
            }
        ));
    }

    #[test]
    fn zero_queues_is_rejected() {
        let mut network = request(VmNetworkBackend::Tap);
        network.ifname = Some("helios0".to_owned());
        network.queues = Some(0);
        let error = network
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                4,
                HostPlatform::LINUX,
            )
            .expect_err("a device always has at least one queue pair");
        assert!(matches!(error, VmNetworkError::ZeroQueues));
    }

    #[test]
    fn ring_layout_properties_reach_the_network_device() {
        let ring = VirtioDeviceProfile {
            ring: VirtioRingLayout::Packed,
            completion: VirtioCompletionOrder::InOrder,
            access: VirtioPlatformAccess::Direct,
        };
        let rendered = request(VmNetworkBackend::User)
            .render(VmNetworkProfile::VirtioPci, ring, 1, HostPlatform::LINUX)
            .expect("the user backend renders with any ring layout");
        assert_eq!(
            rendered.device(),
            "virtio-net-pci,netdev=net0,romfile=,packed=on,in_order=on"
        );
    }

    /// A confined device has to be told to translate, and only a
    /// non-transitional function offers the feature that says so.
    #[test]
    fn a_confined_network_device_negotiates_platform_access() {
        let devices = VirtioDeviceProfile {
            ring: VirtioRingLayout::Split,
            completion: VirtioCompletionOrder::Unordered,
            access: VirtioPlatformAccess::Confined,
        };
        let rendered = request(VmNetworkBackend::User)
            .render(VmNetworkProfile::VirtioPci, devices, 1, HostPlatform::LINUX)
            .expect("the user backend renders behind an IOMMU");
        assert_eq!(
            rendered.device(),
            "virtio-net-pci,netdev=net0,romfile=,disable-legacy=on,iommu_platform=on"
        );
    }

    #[test]
    fn device_properties_are_appended_in_order() {
        let mut network = request(VmNetworkBackend::User);
        network.device_props = vec![
            "csum=off".parse().expect("csum is a known property"),
            "host_tso4=on"
                .parse()
                .expect("host_tso4 is a known property"),
        ];
        let rendered = network
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                1,
                HostPlatform::LINUX,
            )
            .expect("known properties render");
        assert_eq!(
            rendered.device(),
            "virtio-net-pci,netdev=net0,csum=off,host_tso4=on,romfile="
        );
    }

    #[test]
    fn unknown_device_properties_are_rejected_rather_than_forwarded() {
        let error = VirtioNetProperty::from_str("gso=on")
            .expect_err("`gso` is not a virtio-net device property");
        assert!(matches!(
            error,
            VmNetworkError::UnknownDeviceProperty { .. }
        ));
    }

    #[test]
    fn device_properties_must_be_key_value_pairs() {
        let error = VirtioNetProperty::from_str("csum").expect_err("a bare key is not a property");
        assert!(matches!(
            error,
            VmNetworkError::MalformedDeviceProperty { .. }
        ));
    }

    #[test]
    fn toggle_properties_reject_non_toggle_values() {
        let error = VirtioNetProperty::from_str("csum=1")
            .expect_err("QEMU toggles are spelled `on` and `off`");
        assert!(matches!(
            error,
            VmNetworkError::NonToggleDeviceProperty { name: "csum", .. }
        ));
    }

    #[test]
    fn count_properties_reject_non_numeric_values() {
        let error = VirtioNetProperty::from_str("vectors=many")
            .expect_err("`vectors` counts MSI-X vectors");
        assert!(matches!(
            error,
            VmNetworkError::NonCountDeviceProperty {
                name: "vectors",
                ..
            }
        ));
    }

    #[test]
    fn derived_properties_name_the_flag_that_owns_them() {
        for (raw, owner) in [
            ("mq=on", "--net-queues"),
            ("vectors=8", "--net-queues"),
            ("packed=on", "--virtio-packed"),
        ] {
            let mut network = request(VmNetworkBackend::User);
            network.device_props = vec![raw.parse().expect("the property name is known")];
            let error = network
                .render(
                    VmNetworkProfile::VirtioPci,
                    split_ring(),
                    1,
                    HostPlatform::LINUX,
                )
                .expect_err("a derived property has exactly one source");
            match error {
                VmNetworkError::DerivedDeviceProperty { owner: actual, .. } => {
                    assert_eq!(actual, owner)
                }
                other => panic!("expected a derived-property error, got {other}"),
            }
        }
    }

    #[test]
    fn a_repeated_device_property_is_rejected() {
        let mut network = request(VmNetworkBackend::User);
        network.device_props = vec![
            "csum=on".parse().expect("csum is a known property"),
            "csum=off".parse().expect("csum is a known property"),
        ];
        let error = network
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                1,
                HostPlatform::LINUX,
            )
            .expect_err("a property set twice has no defined value");
        assert!(matches!(
            error,
            VmNetworkError::DuplicateDeviceProperty { name: "csum" }
        ));
    }

    #[test]
    fn device_properties_round_trip_through_the_config_file() {
        let property: VirtioNetProperty =
            serde_json::from_str("\"host_tso6=on\"").expect("a known property decodes");
        assert_eq!(property.name(), "host_tso6");
        let encoded = serde_json::to_string(&property).expect("a property encodes");
        assert_eq!(encoded, "\"host_tso6=on\"");
    }

    #[test]
    fn command_line_arguments_win_over_the_config_file() {
        let args = VmNetworkArgs {
            backend: Some(VmNetworkBackend::Tap),
            queues: None,
            ifname: Some("helios0".to_owned()),
            bridge: None,
            socket_vmnet_path: None,
            socket_vmnet_client: None,
            device_props: Vec::new(),
            pcap: None,
        };
        let file = VmNetworkFile {
            backend: Some(VmNetworkBackend::User),
            queues: Some(2),
            ifname: Some("helios1".to_owned()),
            ..VmNetworkFile::default()
        };
        let network = VmNetwork::resolve(args, file);
        assert_eq!(network.backend, VmNetworkBackend::Tap);
        assert_eq!(network.ifname.as_deref(), Some("helios0"));
        assert_eq!(network.queues, Some(2));
    }

    #[test]
    fn the_dhcp_pool_sits_above_the_bridge_address() {
        let address: Ipv4Net = "10.77.0.1/24".parse().expect("a valid CIDR");
        let (start, end) = dhcp_range(address).expect("a /24 has a usable pool");
        assert_eq!(start, Ipv4Addr::new(10, 77, 0, 2));
        assert_eq!(end, Ipv4Addr::new(10, 77, 0, 129));
    }

    #[test]
    fn the_setup_plan_creates_a_tap_matching_the_requested_queue_mode() {
        let mut command = NetSetupCommand {
            network: VmNetworkArgs {
                backend: Some(VmNetworkBackend::Tap),
                queues: None,
                ifname: Some("helios0".to_owned()),
                bridge: Some("helios-br0".to_owned()),
                socket_vmnet_path: None,
                socket_vmnet_client: None,
                device_props: Vec::new(),
                pcap: None,
            },
            bridge_address: "10.77.0.1/24".parse().expect("a valid CIDR"),
            uplink: Some("eth0".to_owned()),
            no_nat: false,
            dhcp: true,
            dry_run: true,
        };
        let uplink = UplinkForwarding {
            interface: "eth0".to_owned(),
            previous: 0,
        };
        let state = NetState {
            vhost_uid: 1000,
            uplink: Some(uplink.clone()),
        };
        let fresh_host = TapSetupHostState {
            bridge_exists: false,
            tap_exists: false,
            dnsmasq: DnsmasqState::Absent,
        };
        let build = |command: &NetSetupCommand| {
            tap_setup_plan(
                command,
                "helios0",
                "helios-br0",
                (1000, 1000),
                Some(&uplink),
                Some(&state),
                &fresh_host,
            )
        };
        let plan = build(&command).expect("a fully specified tap plan builds");
        let rendered: Vec<String> = plan.iter().map(|step| step.display(true)).collect();
        // The record of what setup changes is written before anything is
        // changed. Then the vhost-net node is granted to this account
        // only after the module is loaded and udev has finished applying
        // its own rule, and before the tap that depends on it is created.
        assert_eq!(
            &rendered[..4],
            [
                "sudo tee /var/run/helios-net-helios-br0.json",
                "sudo modprobe vhost_net",
                "sudo udevadm settle",
                "sudo setfacl -m u:1000:rw /dev/vhost-net",
            ]
        );
        assert_eq!(
            plan[0].stdin.as_deref(),
            Some(r#"{"vhost_uid":1000,"uplink":{"interface":"eth0","previous":0}}"#)
        );
        assert!(
            !rendered
                .iter()
                .any(|step| step.contains("chmod") || step.contains("ip_forward")),
            "no world access to the node and no global forwarding: {rendered:?}"
        );
        assert!(rendered.iter().any(|step| {
            step.starts_with("sudo ip tuntap add dev helios0 mode tap multi_queue user ")
        }));
        assert!(rendered.contains(&"sudo ip link set helios0 master helios-br0".to_owned()));
        // `shell_words::join` quotes the `key=value` words so every
        // printed step is copy-pasteable into a shell verbatim.
        // Forwarding is enabled for the bridge and the uplink only.
        let forwarding: Vec<&String> = rendered
            .iter()
            .filter(|step| step.contains("forwarding"))
            .collect();
        assert_eq!(
            forwarding,
            [
                "sudo sysctl -w 'net/ipv4/conf/helios-br0/forwarding=1'",
                "sudo sysctl -w 'net/ipv4/conf/eth0/forwarding=1'",
            ]
        );
        let flush_idx = rendered
            .iter()
            .position(|step| step == "sudo nft flush chain inet helios-nat postrouting")
            .expect("nft chain flush must precede rule insertion");
        let rule_idx = rendered
            .iter()
            .position(|step| step.contains("masquerade"))
            .expect("masquerade rule must be present");
        assert!(
            flush_idx < rule_idx,
            "nft flush chain must precede nft add rule: {rendered:?}"
        );
        assert!(
            rendered
                .iter()
                .any(|step| step.contains("--dhcp-range=10.77.0.2,10.77.0.129,255.255.255.0,12h"))
        );
        for queues in [1, 4] {
            command.network.queues = Some(queues);
            let plan = build(&command).expect("valid queue mode");
            let tap = plan
                .iter()
                .map(|step| step.display(true))
                .find(|step| step.starts_with("sudo ip tuntap add "))
                .expect("tap creation command");
            assert_eq!(tap.contains("multi_queue"), queues > 1);
        }
        command.network.queues = Some(0);
        assert!(matches!(
            build(&command),
            Err(VmNetworkSetupError::Network(VmNetworkError::ZeroQueues))
        ));
    }

    #[test]
    fn a_setup_without_nat_touches_no_forwarding_setting() {
        let command = NetSetupCommand {
            network: VmNetworkArgs {
                backend: Some(VmNetworkBackend::Tap),
                queues: None,
                ifname: Some("helios0".to_owned()),
                bridge: Some("helios-br0".to_owned()),
                socket_vmnet_path: None,
                socket_vmnet_client: None,
                device_props: Vec::new(),
                pcap: None,
            },
            bridge_address: "10.77.0.1/24".parse().expect("a valid CIDR"),
            uplink: None,
            no_nat: true,
            dhcp: false,
            dry_run: true,
        };
        let state = NetState {
            vhost_uid: 1000,
            uplink: None,
        };
        let fresh_host = TapSetupHostState {
            bridge_exists: false,
            tap_exists: false,
            dnsmasq: DnsmasqState::Absent,
        };
        let plan = tap_setup_plan(
            &command,
            "helios0",
            "helios-br0",
            (1000, 1000),
            None,
            Some(&state),
            &fresh_host,
        )
        .expect("a plan without NAT builds");
        let rendered: Vec<String> = plan.iter().map(|step| step.display(true)).collect();
        assert!(
            !rendered
                .iter()
                .any(|step| step.contains("forwarding") || step.contains("nft"))
        );
        assert_eq!(
            plan[0].stdin.as_deref(),
            Some(r#"{"vhost_uid":1000,"uplink":null}"#)
        );
    }

    #[test]
    fn the_teardown_restores_what_setup_recorded() {
        let state = NetState {
            vhost_uid: 1000,
            uplink: Some(UplinkForwarding {
                interface: "eth0".to_owned(),
                previous: 0,
            }),
        };
        let rendered: Vec<String> = restore_host_state("helios-br0", &state, true)
            .iter()
            .map(|step| step.display(true))
            .collect();
        assert_eq!(
            rendered,
            [
                "sudo sysctl -w 'net/ipv4/conf/eth0/forwarding=0'",
                "sudo setfacl -x u:1000 /dev/vhost-net",
                "sudo rm -f /var/run/helios-net-helios-br0.json",
            ]
        );
        // A host that already forwarded on the uplink keeps doing so, and
        // a node that no longer exists has no entry to remove.
        let state = NetState {
            uplink: state.uplink.map(|uplink| UplinkForwarding {
                previous: 1,
                ..uplink
            }),
            ..state
        };
        let rendered: Vec<String> = restore_host_state("helios-br0", &state, false)
            .iter()
            .map(|step| step.display(true))
            .collect();
        assert_eq!(
            rendered,
            [
                "sudo sysctl -w 'net/ipv4/conf/eth0/forwarding=1'",
                "sudo rm -f /var/run/helios-net-helios-br0.json",
            ]
        );
    }

    #[test]
    fn the_state_record_round_trips_through_its_serialisation() {
        let state = NetState {
            vhost_uid: 501,
            uplink: Some(UplinkForwarding {
                interface: "eth0.100".to_owned(),
                previous: 1,
            }),
        };
        let encoded = serde_json::to_string(&state).expect("serialises");
        assert_eq!(
            serde_json::from_str::<NetState>(&encoded).expect("deserialises"),
            state
        );
        // A dot in an interface name stays literal in the sysctl name.
        assert_eq!(
            forwarding_sysctl("eth0.100"),
            "net/ipv4/conf/eth0.100/forwarding"
        );
    }

    #[test]
    fn a_teardown_without_a_record_names_the_file_it_looked_for() {
        let error = NetState::load("helios-no-such-bridge")
            .expect_err("no record exists for a bridge that was never set up");
        assert!(matches!(
            error,
            VmNetworkSetupError::StateMissing { ref path }
                if path == Path::new("/var/run/helios-net-helios-no-such-bridge.json")
        ));
    }

    #[test]
    fn the_setup_helper_only_provisions_the_tap_backend() {
        for backend in [
            VmNetworkBackend::User,
            VmNetworkBackend::VmnetShared,
            VmNetworkBackend::SocketVmnet,
        ] {
            let error = require_tap_backend(&request(backend))
                .expect_err("only tap has host state to provision");
            assert!(matches!(
                error,
                VmNetworkSetupError::UnsupportedBackend { .. }
            ));
        }
    }

    #[test]
    fn pcap_filter_dump_escapes_commas_in_path() {
        let mut network = request(VmNetworkBackend::User);
        network.pcap = Some(PathBuf::from("/tmp/run,1/capture,out.pcap"));
        let rendered = network
            .render(
                VmNetworkProfile::VirtioPci,
                split_ring(),
                1,
                HostPlatform::LINUX,
            )
            .expect("single-queue user backend renders packet dump");
        assert_eq!(
            rendered.packet_dump(),
            Some(
                format!(
                    "filter-dump,id=netdump0,netdev=net0,file=/tmp/run,,1/capture,,out.pcap,maxlen={PCAP_SNAP_LEN}"
                )
                .as_str()
            )
        );
    }

    #[test]
    fn tap_preflight_refuses_missing_and_unusable_vhost_net_when_vhost_is_on() {
        let tap = request(VmNetworkBackend::Tap);
        assert!(tap.uses_vhost());
        tap.check_tap_vhost(VhostNet::Usable)
            .expect("usable vhost-net passes");

        let missing = tap
            .check_tap_vhost(VhostNet::Missing)
            .expect_err("missing /dev/vhost-net must be refused when vhost=on");
        assert!(
            matches!(
                missing,
                VmNetworkError::VhostNetUnusable { ref source }
                    if source.kind() == std::io::ErrorKind::NotFound
            ),
            "unexpected error: {missing}"
        );

        let unusable = tap
            .check_tap_vhost(VhostNet::Unusable(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied,
            )))
            .expect_err("unusable /dev/vhost-net must be refused when vhost=on");
        assert!(
            matches!(
                unusable,
                VmNetworkError::VhostNetUnusable { ref source }
                    if source.kind() == std::io::ErrorKind::PermissionDenied
            ),
            "unexpected error: {unusable}"
        );

        let tempdir = tempfile::tempdir().expect("tempdir");
        let missing_node = tempdir.path().join("no-such-vhost-net");
        let probed = VhostNet::probe_path(&missing_node);
        assert!(matches!(probed, VhostNet::Missing));
        assert!(tap.check_tap_vhost(probed).is_err());

        // When `--net-pcap` disables vhost (`vhost=off`), a missing node does not block.
        let mut capture = request(VmNetworkBackend::Tap);
        capture.pcap = Some(PathBuf::from("/tmp/trace.pcap"));
        assert!(!capture.uses_vhost());
        capture
            .check_tap_vhost(VhostNet::Missing)
            .expect("vhost=off does not need /dev/vhost-net");
    }

    #[test]
    fn teardown_plan_marks_nft_delete_conditional_and_runs_no_privileged_probes() {
        let state = NetState {
            vhost_uid: 1000,
            uplink: Some(UplinkForwarding {
                interface: "eth0".to_owned(),
                previous: 0,
            }),
        };
        let host = TapTeardownHostState {
            dnsmasq: Some(DnsmasqTeardown::Running { pid: 4242 }),
            tap_exists: true,
            bridge_exists: true,
            vhost_node_present: true,
        };
        let plan = tap_teardown_plan("helios0", "helios-br0", &state, &host);
        let dry_run_lines: Vec<String> =
            plan.iter().map(|step| step.display_dry_run(true)).collect();
        assert_eq!(
            dry_run_lines,
            [
                "sudo kill 4242",
                "sudo rm -f /var/run/helios-dnsmasq-helios-br0.pid",
                "sudo nft delete table inet helios-nat  # if nft table inet helios-nat exists",
                "sudo ip link del helios0",
                "sudo ip link del helios-br0",
                "sudo sysctl -w 'net/ipv4/conf/eth0/forwarding=0'",
                "sudo setfacl -x u:1000 /dev/vhost-net",
                "sudo rm -f /var/run/helios-net-helios-br0.json",
            ]
        );
        // The underlying nft delete step carries the `nft list table` probe.
        let nft_step = &plan[2];
        assert_eq!(
            nft_step.display(true),
            "sudo nft delete table inet helios-nat"
        );
        let condition = nft_step
            .condition
            .as_ref()
            .expect("nft delete must carry a condition");
        assert_eq!(
            condition.probe.display(true),
            "sudo nft list table inet helios-nat"
        );

        // Stale dnsmasq pid file removes the file without sending SIGTERM to a dead pid.
        let stale_host = TapTeardownHostState {
            dnsmasq: Some(DnsmasqTeardown::Stale),
            tap_exists: false,
            bridge_exists: false,
            vhost_node_present: false,
        };
        let stale_lines: Vec<String> =
            tap_teardown_plan("helios0", "helios-br0", &state, &stale_host)
                .iter()
                .map(|step| step.display_dry_run(true))
                .collect();
        assert!(!stale_lines.iter().any(|line| line.contains("kill")));
        assert!(
            stale_lines.contains(&"sudo rm -f /var/run/helios-dnsmasq-helios-br0.pid".to_owned())
        );
    }

    #[test]
    fn net_state_reconciliation_supports_idempotent_reruns_and_refuses_conflicts() {
        let path = Path::new("/var/run/helios-net-helios-br0.json");
        let original_uplink = UplinkForwarding {
            interface: "eth0".to_owned(),
            previous: 0,
        };
        let live_uplink = UplinkForwarding {
            interface: "eth0".to_owned(),
            previous: 1,
        };

        // Fresh host writes a new record.
        assert_eq!(
            reconcile_net_state(None, path, 1000, Some(&original_uplink))
                .expect("fresh setup succeeds"),
            Some(NetState {
                vhost_uid: 1000,
                uplink: Some(original_uplink.clone()),
            })
        );

        // Re-run with matching uid and uplink preserves `previous: 0` (returns `None`).
        let existing = NetState {
            vhost_uid: 1000,
            uplink: Some(original_uplink.clone()),
        };
        assert_eq!(
            reconcile_net_state(Some(&existing), path, 1000, Some(&live_uplink))
                .expect("matching re-run succeeds without clobbering state"),
            None
        );

        // Re-run with `--net-no-nat` after NAT setup keeps the original uplink record.
        assert_eq!(
            reconcile_net_state(Some(&existing), path, 1000, None)
                .expect("no-nat re-run keeps original uplink record"),
            None
        );

        // Re-run adding NAT after an earlier `--net-no-nat` setup records the uplink.
        let no_nat_existing = NetState {
            vhost_uid: 1000,
            uplink: None,
        };
        assert_eq!(
            reconcile_net_state(Some(&no_nat_existing), path, 1000, Some(&original_uplink))
                .expect("adding NAT updates the state record"),
            Some(NetState {
                vhost_uid: 1000,
                uplink: Some(original_uplink),
            })
        );

        // Different uid is refused.
        let owner_err = reconcile_net_state(Some(&existing), path, 2000, Some(&live_uplink))
            .expect_err("different uid must be refused");
        assert!(matches!(
            owner_err,
            VmNetworkSetupError::StateOwnerMismatch {
                recorded: 1000,
                requested: 2000,
                ..
            }
        ));

        // Different uplink interface is refused.
        let other_uplink = UplinkForwarding {
            interface: "eth1".to_owned(),
            previous: 0,
        };
        let uplink_err = reconcile_net_state(Some(&existing), path, 1000, Some(&other_uplink))
            .expect_err("different uplink must be refused");
        assert!(matches!(
            uplink_err,
            VmNetworkSetupError::StateUplinkMismatch {
                ref recorded,
                ref requested,
                ..
            } if recorded == "eth0" && requested == "eth1"
        ));
    }

    #[test]
    fn setup_plan_reruns_are_idempotent_for_nft_and_dnsmasq() {
        let command = NetSetupCommand {
            network: VmNetworkArgs {
                backend: Some(VmNetworkBackend::Tap),
                queues: None,
                ifname: Some("helios0".to_owned()),
                bridge: Some("helios-br0".to_owned()),
                socket_vmnet_path: None,
                socket_vmnet_client: None,
                device_props: Vec::new(),
                pcap: None,
            },
            bridge_address: "10.77.0.1/24".parse().expect("a valid CIDR"),
            uplink: Some("eth0".to_owned()),
            no_nat: false,
            dhcp: true,
            dry_run: true,
        };
        let uplink = UplinkForwarding {
            interface: "eth0".to_owned(),
            previous: 1,
        };

        // Re-run on an already-provisioned host with matching dnsmasq running:
        // - no `tee` overwriting state
        // - no `ip link add` / `ip tuntap add`
        // - `nft flush chain` precedes `nft add rule` so one masquerade rule remains
        // - no duplicate `dnsmasq` spawned
        let provisioned = TapSetupHostState {
            bridge_exists: true,
            tap_exists: true,
            dnsmasq: DnsmasqState::RunningMatching { pid: 9001 },
        };
        let rerun_plan = tap_setup_plan(
            &command,
            "helios0",
            "helios-br0",
            (1000, 1000),
            Some(&uplink),
            None,
            &provisioned,
        )
        .expect("re-run plan builds");
        let rerun_rendered: Vec<String> =
            rerun_plan.iter().map(|step| step.display(true)).collect();
        assert!(!rerun_rendered.iter().any(|step| step.contains("tee")));
        assert!(!rerun_rendered.iter().any(|step| step.contains("link add")));
        assert!(
            !rerun_rendered
                .iter()
                .any(|step| step.contains("tuntap add"))
        );
        assert!(!rerun_rendered.iter().any(|step| step.contains("dnsmasq")));
        let flush_idx = rerun_rendered
            .iter()
            .position(|step| step == "sudo nft flush chain inet helios-nat postrouting")
            .expect("flush chain on re-run");
        let rule_idx = rerun_rendered
            .iter()
            .position(|step| step.contains("masquerade"))
            .expect("masquerade rule on re-run");
        assert!(flush_idx < rule_idx);

        // Stale pid file removes it and starts dnsmasq cleanly.
        let stale = TapSetupHostState {
            dnsmasq: DnsmasqState::StalePidFile,
            ..provisioned.clone()
        };
        let stale_rendered: Vec<String> = tap_setup_plan(
            &command,
            "helios0",
            "helios-br0",
            (1000, 1000),
            Some(&uplink),
            None,
            &stale,
        )
        .expect("stale pid plan builds")
        .iter()
        .map(|step| step.display(true))
        .collect();
        let rm_idx = stale_rendered
            .iter()
            .position(|step| step == "sudo rm -f /var/run/helios-dnsmasq-helios-br0.pid")
            .expect("stale pid file removed");
        let dnsmasq_idx = stale_rendered
            .iter()
            .position(|step| step.starts_with("sudo dnsmasq "))
            .expect("dnsmasq started after removing stale pid file");
        assert!(rm_idx < dnsmasq_idx);

        // Running dnsmasq with different args is stopped, pid file removed, and restarted.
        let different = TapSetupHostState {
            dnsmasq: DnsmasqState::RunningDifferent { pid: 7777 },
            ..provisioned
        };
        let diff_plan = tap_setup_plan(
            &command,
            "helios0",
            "helios-br0",
            (1000, 1000),
            Some(&uplink),
            None,
            &different,
        )
        .expect("restart plan builds");
        let diff_rendered: Vec<String> = diff_plan.iter().map(|step| step.display(true)).collect();
        let kill_idx = diff_rendered
            .iter()
            .position(|step| step == "sudo kill 7777")
            .expect("old dnsmasq killed");
        assert_eq!(diff_plan[kill_idx].wait_pid_exit, Some(7777));
        let rm_idx = diff_rendered
            .iter()
            .position(|step| step == "sudo rm -f /var/run/helios-dnsmasq-helios-br0.pid")
            .expect("old pid file removed");
        let dnsmasq_idx = diff_rendered
            .iter()
            .position(|step| step.starts_with("sudo dnsmasq "))
            .expect("replacement dnsmasq started");
        assert!(kill_idx < rm_idx && rm_idx < dnsmasq_idx);
    }

    #[test]
    fn classify_dnsmasq_cmdline_distinguishes_matching_different_and_recycled_pids() {
        let pid_file = dnsmasq_pid_file("helios-br0");
        let expected = dnsmasq_args(
            "helios-br0",
            "10.77.0.1/24".parse().expect("valid CIDR"),
            &pid_file,
        )
        .expect("args");

        let mut matching = b"/usr/sbin/dnsmasq\0".to_vec();
        for arg in &expected {
            matching.extend_from_slice(arg.as_bytes());
            matching.push(0);
        }
        assert_eq!(
            classify_dnsmasq_cmdline(123, &matching, &expected),
            DnsmasqState::RunningMatching { pid: 123 }
        );

        let other = dnsmasq_args(
            "helios-br0",
            "10.88.0.1/24".parse().expect("valid CIDR"),
            &pid_file,
        )
        .expect("other args");
        let mut different = b"dnsmasq\0".to_vec();
        for arg in &other {
            different.extend_from_slice(arg.as_bytes());
            different.push(0);
        }
        assert_eq!(
            classify_dnsmasq_cmdline(123, &different, &expected),
            DnsmasqState::RunningDifferent { pid: 123 }
        );

        let recycled = b"/usr/bin/sleep\x0060\0";
        assert_eq!(
            classify_dnsmasq_cmdline(123, recycled, &expected),
            DnsmasqState::StalePidFile
        );
    }
}
