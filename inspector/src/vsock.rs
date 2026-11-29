//! The host end of the guest's vsock link.
//!
//! `AF_VSOCK` exists on Linux and nowhere else this inspector runs, and
//! even on Linux QEMU can only give a guest a vsock device through
//! `/dev/vhost-vsock`. Both facts are checked before a VM is built
//! rather than discovered as a confusing QEMU failure, and neither is
//! ever papered over: a session asked for the vsock transport on a host
//! that cannot provide it fails with [`VsockUnsupported`] instead of
//! quietly running on the serial line.

use crate::serial::{RpcReader, RpcWriter, TransportHalf};

/// How long the host retries the connection after the guest debugger
/// announced it entered `wasi:cli/run`.
///
/// The marker says the component started, not that it has reached its
/// `listen` call, so the first connection attempts legitimately find
/// nothing bound yet.
#[cfg(target_os = "linux")]
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg(target_os = "linux")]
const CONNECT_POLL: std::time::Duration = std::time::Duration::from_millis(50);

/// Why this host cannot carry the inspector RPC over vsock.
///
/// Every variant is part of the typed contract on every host — the tests
/// below pin the messages and the documentation quotes them wherever the
/// inspector is built — so each one carries the `cfg_attr` that says
/// which host can actually construct it.
#[derive(Debug, thiserror::Error)]
pub(crate) enum VsockUnsupported {
    #[error(
        "vsock needs an AF_VSOCK host socket, which only Linux provides; \
         run this session with --rpc-transport serial"
    )]
    #[cfg_attr(
        all(target_os = "linux", not(test)),
        expect(
            dead_code,
            reason = "only constructed on non-Linux hosts where AF_VSOCK is absent"
        )
    )]
    HostOperatingSystem,
    #[error(
        "vsock needs {VHOST_VSOCK_DEVICE_NAME}, which this host does not expose; \
         load the vhost_vsock kernel module (modprobe vhost_vsock) or run this \
         session with --rpc-transport serial"
    )]
    #[cfg_attr(
        all(not(target_os = "linux"), not(test)),
        expect(
            dead_code,
            reason = "only constructed on Linux hosts probing /dev/vhost-vsock"
        )
    )]
    VhostDeviceMissing,
    #[error(
        "vsock needs {VHOST_VSOCK_DEVICE_NAME} to be readable and writable by this \
         account, and opening it failed: {0}; the node is created root:kvm mode 0660, \
         so put this account in the kvm group or relax the node's mode, or run this \
         session with --rpc-transport serial"
    )]
    #[cfg_attr(
        all(not(target_os = "linux"), not(test)),
        expect(
            dead_code,
            reason = "only constructed on Linux hosts probing /dev/vhost-vsock"
        )
    )]
    VhostDeviceUnusable(#[source] std::io::Error),
}

/// Named separately so the message above renders the same path the
/// preflight checks, on every host.
const VHOST_VSOCK_DEVICE_NAME: &str = "/dev/vhost-vsock";

/// Why the inspector could not open its RPC transport over vsock.
///
/// A host that cannot carry vsock at all is a separate variant from a
/// host that can and did not: the first is answered by choosing the
/// serial transport, the second by looking at the guest.
#[derive(Debug, thiserror::Error)]
pub(crate) enum VsockConnectError {
    #[error("{0}")]
    Unsupported(#[from] VsockUnsupported),
    #[error("failed to connect to guest vsock cid {cid} port {port}: {source}")]
    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            dead_code,
            reason = "only the Linux connect path opens an AF_VSOCK socket; every other host \
                      refuses with Unsupported before it gets here"
        )
    )]
    Connect {
        cid: u32,
        port: u32,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to configure the guest vsock stream nonblocking: {source}")]
    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            dead_code,
            reason = "only the Linux connect path opens an AF_VSOCK socket; every other host \
                      refuses with Unsupported before it gets here"
        )
    )]
    Configure {
        #[source]
        source: std::io::Error,
    },
    #[error("failed to clone the guest vsock stream reader: {source}")]
    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            dead_code,
            reason = "only the Linux connect path opens an AF_VSOCK socket; every other host \
                      refuses with Unsupported before it gets here"
        )
    )]
    Clone {
        #[source]
        source: std::io::Error,
    },
    #[error("failed to register the guest vsock stream {half}: {source}")]
    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            dead_code,
            reason = "only the Linux connect path opens an AF_VSOCK socket; every other host \
                      refuses with Unsupported before it gets here"
        )
    )]
    Register {
        half: TransportHalf,
        #[source]
        source: std::io::Error,
    },
}

/// Checks that this host can give a guest a vsock device at all.
///
/// Called before QEMU is built so an unusable request fails with an
/// explanation rather than as a QEMU device error.
///
/// The check opens the node the way QEMU's vhost backend does rather
/// than merely testing for its presence: the module's udev rule creates
/// it root:kvm mode 0660, so an account outside that group finds the
/// path and still cannot use it. That case used to surface as QEMU
/// dying during device realization — after the debug serial socket
/// existed, and before the guest printed a line.
#[cfg(target_os = "linux")]
pub(crate) fn preflight() -> Result<(), VsockUnsupported> {
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(VHOST_VSOCK_DEVICE_NAME)
    {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Err(VsockUnsupported::VhostDeviceMissing)
        }
        Err(error) => Err(VsockUnsupported::VhostDeviceUnusable(error)),
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn preflight() -> Result<(), VsockUnsupported> {
    Err(VsockUnsupported::HostOperatingSystem)
}

/// Opens the RPC transport to `port` on the guest at `cid`.
#[cfg(target_os = "linux")]
pub(crate) async fn connect(
    cid: u32,
    port: u32,
) -> Result<(RpcReader, RpcWriter), VsockConnectError> {
    use std::io;
    use std::time::Instant;

    let deadline = Instant::now() + CONNECT_TIMEOUT;
    let stream = loop {
        match vsock::VsockStream::connect_with_cid_port(cid, port) {
            Ok(stream) => break stream,
            // The guest binds its listener a moment after the component
            // starts, so a refusal before the deadline is "not yet".
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::NotFound
                        | io::ErrorKind::AddrNotAvailable
                ) && Instant::now() < deadline =>
            {
                async_io::Timer::after(CONNECT_POLL).await;
            }
            Err(source) => {
                return Err(VsockConnectError::Connect { cid, port, source });
            }
        }
    };
    stream
        .set_nonblocking(true)
        .map_err(|source| VsockConnectError::Configure { source })?;
    let read = stream
        .try_clone()
        .map_err(|source| VsockConnectError::Clone { source })?;
    let register = |half| move |source| VsockConnectError::Register { half, source };
    Ok((
        Box::new(
            async_io::Async::new(AsyncVsockStream::new(read))
                .map_err(register(TransportHalf::Reader))?,
        ) as RpcReader,
        Box::new(
            async_io::Async::new(AsyncVsockStream::new(stream))
                .map_err(register(TransportHalf::Writer))?,
        ) as RpcWriter,
    ))
}

#[cfg(not(target_os = "linux"))]
pub(crate) async fn connect(
    cid: u32,
    port: u32,
) -> Result<(RpcReader, RpcWriter), VsockConnectError> {
    let _ = (cid, port);
    Err(VsockUnsupported::HostOperatingSystem.into())
}

#[cfg(target_os = "linux")]
struct AsyncVsockStream {
    stream: vsock::VsockStream,
}

#[cfg(target_os = "linux")]
impl AsyncVsockStream {
    fn new(stream: vsock::VsockStream) -> Self {
        Self { stream }
    }
}

// SAFETY: `AsyncVsockStream`'s `Read` and `Write` implementations only
// forward to `self.stream` and never move out or drop the underlying socket.
#[cfg(target_os = "linux")]
unsafe impl async_io::IoSafe for AsyncVsockStream {}

#[cfg(target_os = "linux")]
impl std::os::fd::AsFd for AsyncVsockStream {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.stream.as_fd()
    }
}

#[cfg(target_os = "linux")]
impl std::io::Read for AsyncVsockStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        std::io::Read::read(&mut self.stream, buf)
    }
}

#[cfg(target_os = "linux")]
impl std::io::Write for AsyncVsockStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        std::io::Write::write(&mut self.stream, buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(&mut self.stream)
    }
}

/// A context id for one guest.
///
/// The hypervisor rejects a duplicate, so the value is derived from the
/// inspector process rather than fixed: two sessions on one host get
/// different ids, and a collision fails QEMU startup loudly instead of
/// silently attaching to the wrong machine. Ids below 3 are reserved.
pub(crate) fn default_guest_cid() -> u32 {
    const FIRST_GUEST_CID: u32 = 3;
    /// Leaves the reserved ids alone and stays inside the range a
    /// 32-bit context id can hold.
    const CID_SPAN: u32 = u32::MAX - FIRST_GUEST_CID - 1;
    FIRST_GUEST_CID + (std::process::id() % CID_SPAN)
}

#[cfg(test)]
mod tests {
    use super::{VHOST_VSOCK_DEVICE_NAME, VsockUnsupported, default_guest_cid, preflight};

    #[test]
    fn every_refusal_names_the_serial_transport_as_the_way_forward() {
        // Both messages are the only thing an operator sees when a
        // session cannot use vsock, so each has to say what to do next
        // rather than only what went wrong.
        for refusal in [
            VsockUnsupported::HostOperatingSystem,
            VsockUnsupported::VhostDeviceMissing,
            VsockUnsupported::VhostDeviceUnusable(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied,
            )),
        ] {
            let message = refusal.to_string();
            assert!(
                message.contains("--rpc-transport serial"),
                "refusal does not name the transport that works here: {message}"
            );
        }
        for refusal in [
            VsockUnsupported::VhostDeviceMissing,
            VsockUnsupported::VhostDeviceUnusable(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied,
            )),
        ] {
            assert!(
                refusal.to_string().contains(VHOST_VSOCK_DEVICE_NAME),
                "a vhost device refusal has to name the device node: {refusal}"
            );
        }
    }

    #[test]
    fn a_guest_context_id_never_lands_on_a_reserved_one() {
        // 0, 1 and 2 belong to the hypervisor, the retired loopback
        // address, and the host itself.
        assert!(default_guest_cid() >= 3);
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn a_host_without_af_vsock_refuses_rather_than_falling_back() {
        assert!(matches!(
            preflight(),
            Err(VsockUnsupported::HostOperatingSystem)
        ));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_linux_host_is_judged_by_opening_its_vhost_device() {
        // Presence is not the question the preflight asks: QEMU needs
        // the node open for read and write, so the verdict has to match
        // what opening it actually does here.
        let expected = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(VHOST_VSOCK_DEVICE_NAME)
            .is_ok();
        assert_eq!(preflight().is_ok(), expected);
    }
}
