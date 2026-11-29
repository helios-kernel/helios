//! The kernel's ownership of the machine's display device.
//!
//! A display device is one of the few pieces of hardware whose state
//! changes without anybody asking: a monitor is plugged in, unplugged,
//! or resized by whatever is hosting this machine, and the device
//! announces it through a configuration-change interrupt. The
//! announcement has to be consumed by somebody — a driver that nobody
//! reads leaves the event latched and the *next* change raises no
//! interrupt at all — so the kernel owns the device and follows its
//! topology for as long as the machine runs.
//!
//! What is displayed is decided by whichever instance holds the claim.
//! It never touches the device: it asks the tasks here, and they are the
//! only code that speaks to the display engine.
//!
//! # SMP contract
//!
//! Three tasks, all local to the processor that brought the device up,
//! because that is the processor the device's interrupt is routed to.
//!
//! * The topology follower parks on the device's own change
//!   notification and never polls.
//! * The control server owns everything that goes up the device's
//!   control queue: display info, resources, frames. It serves one
//!   request at a time, so frames on one display are published in the
//!   order they were asked for.
//! * The cursor server owns the device's cursor queue. It is a separate
//!   task for the reason the hardware has a separate queue: moving the
//!   pointer must not wait behind a frame somebody is presenting.
//!
//! All three hold the same device handle. The trait's own contract says
//! every method takes `&self`, may be called from several tasks at once,
//! and that an implementation serialises access to its own rings.

use arrayvec::ArrayVec;
use core::pin::pin;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use futures::future::{Either, select};
use helios_hal::cpu::Cpu;
use helios_hal::display::{
    BlobScanout, DisplayDevice, DisplayError, FramebufferId, MAX_SCANOUTS, Rect, ScanoutId,
};
use helios_hal::watchdog::Watchdog;
use triomphe::Arc;

use crate::Kernel;
use crate::buffer::Buffer;
use crate::component::{ProviderReceiver, provider_channel};
use crate::exec::monotonic_nanos;
use crate::gpu::BlobHold;

use super::service::{
    BlobSurfaceId, ClaimState, ControlRequest, CursorRequest, DisplayService, DisplayShared,
    FrameToken, REQUEST_QUEUE_DEPTH, SurfaceSource,
};
use super::{DisplayServiceError, MAX_PINNED_FRAMES};

/// Brings the machine's display under kernel ownership and publishes the
/// service `helios:system/display` is served from.
///
/// The device is never handed anywhere else. What callers get back is a
/// handle to the tasks this spawns, which is what a claim and every
/// frame after it travels through.
pub fn install_display_device<CpuImpl, WatchdogImpl, MeasuredBootImpl, Device>(
    kernel: &Kernel<CpuImpl, WatchdogImpl, MeasuredBootImpl>,
    cpu: &CpuImpl,
    device: Device,
) -> DisplayService
where
    CpuImpl: Cpu + Clone + Send + Sync + 'static,
    WatchdogImpl: Watchdog + Clone,
    MeasuredBootImpl: helios_hal::measured_boot::MeasuredBoot,
    Device: DisplayDevice + Clone,
{
    // The native display driver now owns the scanout hardware; stop routing
    // fatal panic text into the firmware GOP linear framebuffer.
    crate::detach_panic_framebuffer();
    let (shared, control_rx, cursor_rx) = display_channels();

    {
        let device = device.clone();
        let shared = shared.clone();
        let cpu = cpu.clone();
        kernel.spawn_local_detached(async move {
            follow_display_topology(&device, &shared, &cpu).await;
        });
    }
    {
        let device = device.clone();
        let shared = shared.clone();
        let cpu = cpu.clone();
        kernel.spawn_local_detached(async move {
            serve_control(&device, &shared, &control_rx, &cpu).await;
        });
    }
    {
        let device = device.clone();
        let shared = shared.clone();
        kernel.spawn_local_detached(async move {
            serve_cursor(&device, &shared, &cursor_rx).await;
        });
    }

    DisplayService::from_shared(shared)
}

/// The shared state and the two inboxes one display's tasks are built
/// around.
///
/// Split out of [`install_display_device`] so a test can drive the same
/// server loops without a kernel to spawn them on.
pub(super) fn display_channels() -> (
    Arc<DisplayShared>,
    ProviderReceiver<ControlRequest>,
    ProviderReceiver<CursorRequest>,
) {
    let (control, control_rx) = provider_channel(REQUEST_QUEUE_DEPTH);
    let (cursor, cursor_rx) = provider_channel(REQUEST_QUEUE_DEPTH);
    let shared = Arc::new(DisplayShared {
        control,
        cursor,
        claim: AtomicU8::new(ClaimState::FREE),
        generation: AtomicU64::new(0),
        release: crate::exec::Notify::new(),
        changes: Arc::new(crate::exec::SequenceSignal::new()),
        scanout_count: AtomicU32::new(0),
    });
    (shared, control_rx, cursor_rx)
}

/// Follows the device's topology for as long as the machine runs.
///
/// The task is what keeps the device's change notification live: each
/// announcement is collected and the new set of scanouts read back, so
/// the device is never left with an event nobody took.
pub(super) async fn follow_display_topology<Device, CpuImpl>(
    device: &Device,
    shared: &DisplayShared,
    cpu: &CpuImpl,
) where
    Device: DisplayDevice,
    CpuImpl: Cpu,
{
    let mut mark = device.display_change_mark();
    match device.scanouts().await {
        Ok(scanouts) => {
            shared
                .scanout_count
                .store(scanouts.len() as u32, Ordering::Release);
            // The bring-up line every other device prints. It is also
            // the only evidence that the display's own tasks are being
            // driven at all: everything else they do is answered to a
            // caller rather than logged.
            tracing::info!(
                scanouts = scanouts.len(),
                enabled = scanouts.iter().filter(|info| info.enabled).count(),
                "display service online"
            );
        }
        Err(error) => tracing::warn!(
            %error,
            "the display device would not report its topology at bring-up"
        ),
    }
    loop {
        device.display_changed(mark).await;
        mark = device.display_change_mark();
        match device.scanouts().await {
            Ok(scanouts) => {
                let enabled = scanouts.iter().filter(|info| info.enabled).count();
                shared
                    .scanout_count
                    .store(scanouts.len() as u32, Ordering::Release);
                shared.changes.bump(monotonic_nanos(cpu));
                tracing::info!(
                    scanouts = scanouts.len(),
                    enabled,
                    "display topology changed"
                );
                for info in &scanouts {
                    tracing::debug!(
                        scanout = info.id.index(),
                        x = info.geometry.x,
                        y = info.geometry.y,
                        width = info.geometry.width,
                        height = info.geometry.height,
                        enabled = info.enabled,
                        "scanout geometry"
                    );
                }
            }
            Err(error) => {
                // The device announced a change and then refused to
                // describe it. The topology the kernel holds is the one
                // it read last; the next announcement re-reads it.
                tracing::warn!(
                    %error,
                    "the display device would not report its topology after announcing a change"
                );
            }
        }
    }
}

/// What one surface's record holds of the resource it shows.
enum SurfaceResource {
    /// A frame buffer the display owner created, and the display
    /// engine's attachment to its backing. The buffer is dropped only
    /// once the resource is destroyed, which is what keeps the run from
    /// going back to a pool the device is still reading, and never when
    /// the engine would not destroy it.
    Framebuffer { id: FramebufferId, backing: Buffer },
    /// A renderer's blob on one scanout, which the gpu path owns and
    /// destroys. The record's hold keeps the gpu path from destroying
    /// the blob until the scanout has stopped reading it.
    Blob {
        layout: BlobScanout,
        surface: BlobSurfaceId,
        hold: BlobHold,
    },
}

impl SurfaceResource {
    /// Device detachment was not acknowledged. Storage cannot return to an
    /// allocator while the device may still read it, even after store teardown.
    fn retain_on_fault(self) {
        match self {
            Self::Framebuffer { backing, .. } => backing.leak(),
            Self::Blob { hold, .. } => core::mem::forget(hold),
        }
    }

    const fn source(&self) -> SurfaceSource {
        match self {
            Self::Framebuffer { id, .. } => SurfaceSource::Framebuffer(*id),
            Self::Blob {
                layout, surface, ..
            } => SurfaceSource::Blob {
                blob: layout.blob,
                surface: *surface,
            },
        }
    }
}

/// One surface the current claim created.
struct SurfaceRecord {
    resource: SurfaceResource,
    /// The output currently reading this resource; absent after replacement
    /// or for a cursor plane, which no scanout latches.
    scanout: Option<ScanoutId>,
    /// How many frames it has published.
    sequence: u64,
}

/// Everything the current claim has the display engine holding.
///
/// The owner task, not the claiming store, is the record of what has to
/// be given back: a store that is killed mid-frame leaves nothing
/// behind, and its resources are still here to be released.
struct ClaimResources {
    generation: u64,
    next_blob_surface: u64,
    surfaces: ArrayVec<SurfaceRecord, MAX_PINNED_FRAMES>,
    /// The outputs this claim pointed at something. Blanked before
    /// anything is destroyed, so the display engine is never reading a
    /// resource whose frames are on their way back to a pool.
    scanouts: ArrayVec<ScanoutId, MAX_SCANOUTS>,
}

impl ClaimResources {
    const fn new() -> Self {
        Self {
            generation: 0,
            next_blob_surface: 0,
            surfaces: ArrayVec::new_const(),
            scanouts: ArrayVec::new_const(),
        }
    }

    /// Transfer the active output away from its previous surface after the
    /// device acknowledges replacement, and remember it for claim release.
    fn note_scanout(&mut self, scanout: ScanoutId) {
        for record in &mut self.surfaces {
            if record.scanout == Some(scanout) {
                record.scanout = None;
            }
        }
        if !self.scanouts.contains(&scanout) && !self.scanouts.is_full() {
            self.scanouts.push(scanout);
        }
    }

    fn record(&mut self, surface: SurfaceSource) -> Option<&mut SurfaceRecord> {
        self.surfaces
            .iter_mut()
            .find(|record| record.resource.source() == surface)
    }
}

/// Serves the display engine's control queue.
pub(super) async fn serve_control<Device, CpuImpl>(
    device: &Device,
    shared: &DisplayShared,
    inbox: &ProviderReceiver<ControlRequest>,
    cpu: &CpuImpl,
) where
    Device: DisplayDevice,
    CpuImpl: Cpu,
{
    let mut held = ClaimResources::new();
    loop {
        // The release is a banked permit rather than a message, and it
        // is polled first: a claim that has been let go is torn down
        // before anything queued under it is served, and the generation
        // check below drops whatever was left in the queue.
        let released = pin!(shared.release.notified());
        let next = pin!(inbox.recv());
        match select(released, next).await {
            Either::Left(((), _)) => {
                // The records' references to the frame buffers go as
                // the resources do, after every output stopped latching.
                release_claim(device, &mut held).await;
                shared.claim.store(ClaimState::FREE, Ordering::Release);
            }
            Either::Right((Some(request), _)) => {
                serve_control_request(device, shared, &mut held, request, cpu).await;
            }
            Either::Right((None, _)) => return,
        }
    }
}

async fn serve_control_request<Device, CpuImpl>(
    device: &Device,
    shared: &DisplayShared,
    held: &mut ClaimResources,
    request: ControlRequest,
    cpu: &CpuImpl,
) where
    Device: DisplayDevice,
    CpuImpl: Cpu,
{
    let generation = shared.generation.load(Ordering::Acquire);
    if request.generation() != generation {
        // A request that outlived its claim. Nothing is answered: the
        // instance that asked is gone, so the reply channel's other end
        // is gone with it, and serving the request against whoever holds
        // the display now would let a dead compositor draw on a live
        // one's screen.
        return;
    }
    if held.generation != generation {
        held.generation = generation;
    }
    match request {
        ControlRequest::Scanouts { reply, .. } => {
            let _ = reply.send(device.scanouts().await.map_err(DisplayServiceError::from));
        }
        ControlRequest::Modes { scanout, reply, .. } => {
            let _ = reply.send(
                device
                    .preferred_mode(scanout)
                    .await
                    .map_err(DisplayServiceError::from),
            );
        }
        ControlRequest::CreateSurface {
            scanout,
            mode,
            format,
            backing,
            reply,
            ..
        } => {
            // A host call that stopped waiting closes its end before it
            // goes. One that went before this was served is owed
            // nothing, and one that went while the device was creating
            // the resource can never learn its identity to destroy it,
            // so the resource goes back here.
            if reply.is_canceled() {
                return;
            }
            let outcome = create_surface(device, held, scanout, mode, format, backing).await;
            if let Err(Ok(framebuffer)) = reply.send(outcome) {
                destroy_surface(device, held, SurfaceSource::Framebuffer(framebuffer)).await;
            }
        }
        ControlRequest::CreateBlobSurface {
            scanout,
            layout,
            hold,
            reply,
            ..
        } => {
            if reply.is_canceled() {
                return;
            }
            let outcome = create_blob_surface(device, held, scanout, layout, hold).await;
            if let Err(Ok(surface)) = reply.send(outcome) {
                destroy_surface(device, held, surface).await;
            }
        }

        ControlRequest::CreateCursor {
            format,
            backing,
            reply,
            ..
        } => {
            let outcome = create_cursor(device, held, format, backing).await;
            let _ = reply.send(outcome);
        }
        ControlRequest::ActivateSurface {
            surface,
            scanout,
            mode,
            reply,
            ..
        } => {
            let outcome = match held.record(surface) {
                Some(record) => match &record.resource {
                    SurfaceResource::Framebuffer { id, .. } => {
                        device.set_scanout(scanout, *id, Rect::of(mode)).await
                    }
                    SurfaceResource::Blob { layout, .. } => {
                        device.set_scanout_blob(scanout, *layout).await
                    }
                }
                .map_err(DisplayServiceError::from),
                None => Err(DisplayServiceError::NotClaimed),
            };
            if outcome.is_ok() {
                held.note_scanout(scanout);
                held.record(surface)
                    .expect("the activated surface remains registered")
                    .scanout = Some(scanout);
            } else if matches!(outcome, Err(DisplayServiceError::DeviceFault)) {
                // An unanswered command may still attach this resource. Keep
                // both possible owners associated until a confirmed detach.
                if let Some(record) = held.record(surface) {
                    record.scanout = Some(scanout);
                }
            }
            let _ = reply.send(outcome);
        }
        ControlRequest::DestroySurface { surface, .. } => {
            destroy_surface(device, held, surface).await;
        }
        ControlRequest::Present {
            surface,
            region,
            vsync,
            reply,
            ..
        } => {
            // A frame buffer's pixels are the compositor's pages, copied
            // in before the flush; a blob's are already the device's, so
            // presenting it is the flush alone.
            let flushed = match surface {
                SurfaceSource::Framebuffer(framebuffer) => device.flush(framebuffer, region).await,
                SurfaceSource::Blob { blob, .. } => device.flush_blob(blob, region).await,
            };
            let outcome = match flushed {
                Ok(()) => {
                    let sequence = match held.record(surface) {
                        Some(record) => {
                            record.sequence += 1;
                            record.sequence
                        }
                        None => 0,
                    };
                    let presented_nanos = monotonic_nanos(cpu);
                    vsync.publish(sequence, presented_nanos);
                    Ok(FrameToken {
                        sequence,
                        presented_nanos,
                    })
                }
                Err(error) => Err(DisplayServiceError::from(error)),
            };
            let _ = reply.send(outcome);
        }
        ControlRequest::SetCursor {
            scanout,
            position,
            image,
            reply,
            ..
        } => {
            let _ = reply.send(
                device
                    .set_cursor(scanout, position, image)
                    .await
                    .map_err(DisplayServiceError::from),
            );
        }
    }
}

async fn create_surface<Device: DisplayDevice>(
    device: &Device,
    held: &mut ClaimResources,
    scanout: ScanoutId,
    mode: helios_hal::display::DisplayMode,
    format: helios_hal::display::PixelFormat,
    backing: Buffer,
) -> Result<FramebufferId, DisplayServiceError> {
    if held.surfaces.is_full() {
        return Err(DisplayServiceError::TooManySurfaces);
    }
    let (framebuffer, backing) = create_framebuffer(device, mode, format, backing).await?;
    if let Err(error) = device
        .set_scanout(scanout, framebuffer, Rect::of(mode))
        .await
    {
        // The resource exists but nothing shows it. Handing the caller a
        // surface it could draw into and never see would be worse than
        // the refusal, so the resource goes back before the error does.
        release_framebuffer(device, framebuffer, backing).await;
        return Err(DisplayServiceError::from(error));
    }
    held.note_scanout(scanout);
    held.surfaces.push(SurfaceRecord {
        resource: SurfaceResource::Framebuffer {
            id: framebuffer,
            backing,
        },
        scanout: Some(scanout),
        sequence: 0,
    });
    Ok(framebuffer)
}

/// Point `scanout` at a frame inside a renderer's blob.
///
/// Nothing is created: the blob is the gpu path's resource. A blob may
/// be shown on several scanouts, one surface each.
async fn create_blob_surface<Device: DisplayDevice>(
    device: &Device,
    held: &mut ClaimResources,
    scanout: ScanoutId,
    layout: helios_hal::display::BlobScanout,
    hold: BlobHold,
) -> Result<SurfaceSource, DisplayServiceError> {
    debug_assert_eq!(hold.blob(), layout.blob, "the hold is on the blob shown");
    if held.surfaces.is_full() {
        return Err(DisplayServiceError::TooManySurfaces);
    }
    let identity = held
        .next_blob_surface
        .checked_add(1)
        .ok_or(DisplayServiceError::DeviceFault)?;
    let surface = BlobSurfaceId(identity);
    if let Err(error) = device.set_scanout_blob(scanout, layout).await {
        if matches!(&error, DisplayError::Transport(_)) {
            tracing::error!(%error, scanout = scanout.index(), blob = layout.blob.raw(),
                "the device did not acknowledge blob scanout; its storage remains retained");
            core::mem::forget(hold);
        }
        return Err(DisplayServiceError::from(error));
    }
    held.next_blob_surface = identity;
    held.note_scanout(scanout);
    held.surfaces.push(SurfaceRecord {
        resource: SurfaceResource::Blob {
            layout,
            surface,
            hold,
        },
        scanout: Some(scanout),
        sequence: 0,
    });
    Ok(SurfaceSource::Blob {
        blob: layout.blob,
        surface,
    })
}

async fn create_cursor<Device: DisplayDevice>(
    device: &Device,
    held: &mut ClaimResources,
    format: helios_hal::display::PixelFormat,
    backing: Buffer,
) -> Result<FramebufferId, DisplayServiceError> {
    if held.surfaces.is_full() {
        return Err(DisplayServiceError::TooManySurfaces);
    }
    let (framebuffer, backing) = create_framebuffer(
        device,
        helios_hal::display::CursorImage::MODE,
        format,
        backing,
    )
    .await?;
    held.surfaces.push(SurfaceRecord {
        resource: SurfaceResource::Framebuffer {
            id: framebuffer,
            backing,
        },
        scanout: None,
        sequence: 0,
    });
    Ok(framebuffer)
}

/// Create a frame buffer over `backing`, and let the run go on a failure
/// only if the display engine answered.
///
/// A refusal the engine answered leaves it holding nothing, so the run
/// goes back with the error. A transport error is not an answer: the
/// request that names the run may still be with the device, which may
/// read those pages at any later time, so the run never goes back to the
/// pool, for the reason [`release_framebuffer`] keeps one the engine
/// would not destroy.
async fn create_framebuffer<Device: DisplayDevice>(
    device: &Device,
    mode: helios_hal::display::DisplayMode,
    format: helios_hal::display::PixelFormat,
    backing: Buffer,
) -> Result<(FramebufferId, Buffer), DisplayServiceError> {
    match device
        .create_framebuffer(mode, format, &[backing.frames()])
        .await
    {
        Ok(framebuffer) => Ok((framebuffer, backing)),
        Err(error) => {
            if let DisplayError::Transport(_) = &error {
                tracing::error!(
                    %error,
                    bytes = backing.bytes(),
                    "the display engine did not answer a frame buffer create; its run is kept \
                     out of the pool for good, because the engine may still be reading it"
                );
                backing.leak();
            }
            Err(DisplayServiceError::from(error))
        }
    }
}

async fn destroy_surface<Device: DisplayDevice>(
    device: &Device,
    held: &mut ClaimResources,
    surface: SurfaceSource,
) {
    let Some(index) = held
        .surfaces
        .iter()
        .position(|record| record.resource.source() == surface)
    else {
        return;
    };
    let record = held.surfaces.remove(index);
    if let Some(scanout) = record.scanout
        && let Err(error) = device.blank_scanout(scanout).await
    {
        tracing::warn!(
            %error,
            scanout = scanout.index(),
            "the display engine would not blank a scanout whose surface is going away; its storage remains retained"
        );
        record.resource.retain_on_fault();
        return;
    }
    release_resource(device, record.resource).await;
}

/// Let one surface's resource go once no output latches it: destroy a
/// frame buffer, and drop the record's hold on a blob. The blob itself
/// is the gpu path's to destroy, which it does only once no scanout
/// holds it.
async fn release_resource<Device: DisplayDevice>(device: &Device, resource: SurfaceResource) {
    match resource {
        SurfaceResource::Framebuffer { id, backing } => {
            release_framebuffer(device, id, backing).await;
        }
        // The scanout was blanked before this, so nothing of the display
        // engine reads the blob any more: the record's hold ends here,
        // and a blob its handle already let go is destroyed after it.
        SurfaceResource::Blob { hold, .. } => drop(hold),
    }
}

/// Destroy one resource, and let its frame buffer go only if the display
/// engine agreed.
///
/// A resource the engine would not destroy is one it may still latch,
/// so the run behind it never goes back to the pool: the device is
/// outside the kernel's trust, and a run handed to the next instance
/// while the engine still reads it would put that instance's memory on
/// the screen. The bytes are lost instead, and said so.
async fn release_framebuffer<Device: DisplayDevice>(
    device: &Device,
    framebuffer: FramebufferId,
    backing: Buffer,
) {
    if let Err(error) = device.destroy_framebuffer(framebuffer).await {
        tracing::error!(
            %error,
            framebuffer = ?framebuffer,
            bytes = backing.bytes(),
            "the display engine would not release a frame buffer; its run is kept out of the \
             pool for good, because the engine may still be reading it"
        );
        backing.leak();
    }
}

/// Hand everything the claim held back to the machine.
///
/// The order is what makes it safe to drop the records' frame buffers
/// afterwards: the pointer comes off, every output stops latching, and
/// only then is a resource dropped. A device still reading a resource
/// whose frames had gone back to a pool would put another instance's
/// memory on the screen.
async fn release_claim<Device: DisplayDevice>(device: &Device, held: &mut ClaimResources) {
    let mut unconfirmed = ArrayVec::<ScanoutId, MAX_SCANOUTS>::new();
    for scanout in &held.scanouts {
        if let Err(error) = device.hide_cursor(*scanout).await {
            tracing::warn!(
                %error,
                scanout = scanout.index(),
                "the display engine would not take the pointer off a released scanout"
            );
        }
        if let Err(error) = device.blank_scanout(*scanout).await {
            tracing::warn!(
                %error,
                scanout = scanout.index(),
                "the display engine would not blank a released scanout; its storage remains retained"
            );
            unconfirmed.push(*scanout);
        }
    }
    let records = core::mem::take(&mut held.surfaces);
    let surfaces = records.len();
    for record in records {
        if record
            .scanout
            .is_some_and(|scanout| unconfirmed.contains(&scanout))
        {
            record.resource.retain_on_fault();
        } else {
            release_resource(device, record.resource).await;
        }
    }
    tracing::info!(
        surfaces,
        scanouts = held.scanouts.len(),
        "display claim released"
    );
    held.scanouts.clear();
}

/// Serves the display engine's cursor queue.
pub(super) async fn serve_cursor<Device: DisplayDevice>(
    device: &Device,
    shared: &DisplayShared,
    inbox: &ProviderReceiver<CursorRequest>,
) {
    while let Some(request) = inbox.recv().await {
        if request.generation() != shared.generation.load(Ordering::Acquire) {
            continue;
        }
        match request {
            CursorRequest::Move {
                scanout,
                position,
                reply,
                ..
            } => {
                let _ = reply.send(
                    device
                        .move_cursor(scanout, position)
                        .await
                        .map_err(DisplayServiceError::from),
                );
            }
            CursorRequest::Hide { scanout, reply, .. } => {
                let _ = reply.send(
                    device
                        .hide_cursor(scanout)
                        .await
                        .map_err(DisplayServiceError::from),
                );
            }
        }
    }
}

impl From<DisplayError> for DisplayServiceError {
    fn from(error: DisplayError) -> Self {
        match error {
            DisplayError::OutOfMemory => Self::OutOfMemory,
            DisplayError::UnknownScanout(scanout) => Self::NoSuchScanout(scanout.index()),
            DisplayError::InvalidParameter | DisplayError::CursorSize { .. } => {
                Self::UnsupportedMode
            }
            DisplayError::RegionOutOfBounds { .. } | DisplayError::BlobLayout { .. } => {
                Self::OutOfBounds
            }
            DisplayError::BlobScanoutUnsupported => Self::NoBlobScanout,
            // Everything left is the display engine failing rather than
            // refusing: a resource the kernel's own bookkeeping named
            // and the device does not have, a backing the kernel built
            // wrong, a code that belongs to no request, a transport
            // fault. A compositor cannot do anything about any of them
            // beyond giving the display back.
            DisplayError::Unspecified
            | DisplayError::UnknownFramebuffer(_)
            | DisplayError::UnknownBlob(_)
            | DisplayError::UnexpectedResponse { .. }
            | DisplayError::TooManyBackingRanges { .. }
            | DisplayError::TooManyFramebuffers { .. }
            | DisplayError::Transport(_) => Self::DeviceFault,
        }
    }
}
