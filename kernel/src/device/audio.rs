//! Kernel-side [`PlaybackDevice`] backed by an isolated user-mode audio driver
//! plugin over a [`ProviderSlot`].
//!
//! A user-mode audio driver (such as Intel HD Audio) exports
//! `helios:system/audio-driver@0.1.0`. The root supervisor installs it through
//! `install-audio-provider` when no in-kernel audio device (`virtio-snd`) is
//! present. The kernel opens the driver, wraps it in [`PluginPlaybackDevice`],
//! and hands that handle to the same [`install_audio_device_with_spawner`]
//! machinery that drives in-kernel `virtio-snd` — so `helios:system/audio`
//! applications (like `audio-test`) play PCM transparently through the plugin.
//!
//! # Restart transparency
//!
//! [`PluginAudioSlot`] owns one persistent [`ProviderSlot<AudioDriverRequest>`]
//! and one [`PluginPlaybackDevice`] for the machine's plugin-backed audio
//! service. If the driver plugin traps, runs out of memory, or is killed:
//! - Its [`GrantLease`](super::GrantLease) masks hardware interrupts, clears
//!   PCI Bus Master, unmaps MMIO, and frees DMA buffers before the device can
//!   be claimed again.
//! - Any in-flight audio control or `write` request completes cleanly with
//!   `AudioError::Transport(IoError::DeviceFault)`, allowing `serve_playback`
//!   to settle and release the player's claim.
//! - [`PluginPlaybackDevice::next_event`] stays parked on its event queue
//!   rather than terminating `drain_audio_events`.
//! - When the root supervisor restarts the plugin, the replacement runner
//!   replaces the sender inside the same [`ProviderSlot`], so subsequent
//!   playback sessions work immediately against the restarted driver.
//!
//! # Concurrency contract
//!
//! [`PluginPlaybackDevice`] is lock-free on the audio I/O path: every request
//! travels over [`ProviderSlot::send`] and awaits a per-request `oneshot`
//! answer. Unsolicited hardware events travel through a bounded lock-free
//! [`ConcurrentQueue`] plus a [`Notify`] waiter.

use alloc::vec::Vec;

use concurrent_queue::ConcurrentQueue;
use futures::channel::oneshot;
use helios_hal::audio::{
    AudioError, AudioEvent, AudioResult, ChannelMapList, JackList, PcmParams, PlaybackDevice,
    StreamId, StreamList, XferStatus,
};
use helios_hal::io::IoError;
use spin::Mutex;
use triomphe::Arc;

use crate::DeviceName;
use crate::component::{ProviderError, ProviderSlot};
use crate::exec::Notify;

/// Depth of the kernel -> audio-driver plugin provider channel.
///
/// Large enough to hold `PERIODS_IN_FLIGHT` (4) concurrent period writes plus
/// control transitions (`set-params`, `prepare`, `start`, `stop`, `release`)
/// without stalling the playback task.
pub const AUDIO_DRIVER_QUEUE_DEPTH: usize = 16;

/// Bounded capacity for unsolicited hardware events pushed by the plugin.
const AUDIO_EVENT_QUEUE_DEPTH: usize = 64;

/// One operation sent from [`PluginPlaybackDevice`] to the user-mode audio
/// driver plugin runner.
pub enum AudioDriverRequest {
    SetParams {
        stream: StreamId,
        params: PcmParams,
        reply: oneshot::Sender<AudioResult<()>>,
    },
    Prepare {
        stream: StreamId,
        reply: oneshot::Sender<AudioResult<()>>,
    },
    Start {
        stream: StreamId,
        reply: oneshot::Sender<AudioResult<()>>,
    },
    Stop {
        stream: StreamId,
        reply: oneshot::Sender<AudioResult<()>>,
    },
    Release {
        stream: StreamId,
        reply: oneshot::Sender<AudioResult<()>>,
    },
    Write {
        stream: StreamId,
        period: Vec<u8>,
        reply: oneshot::Sender<AudioResult<XferStatus>>,
    },
}

struct PluginPlaybackInner {
    device: DeviceName,
    streams: StreamList,
    slot: ProviderSlot<AudioDriverRequest>,
    events: ConcurrentQueue<AudioEvent>,
    event_notify: Notify,
}

/// A [`PlaybackDevice`] whose PCM playback and hardware events are served by
/// an isolated user-mode audio driver plugin through a [`ProviderSlot`].
#[derive(Clone)]
pub struct PluginPlaybackDevice {
    inner: Arc<PluginPlaybackInner>,
}

impl PluginPlaybackDevice {
    /// Constructs a playback device over `slot` with the stream topology
    /// reported by the driver's `open` call.
    pub fn new(
        device: DeviceName,
        streams: StreamList,
        slot: ProviderSlot<AudioDriverRequest>,
    ) -> Self {
        Self {
            inner: Arc::new(PluginPlaybackInner {
                device,
                streams,
                slot,
                events: ConcurrentQueue::bounded(AUDIO_EVENT_QUEUE_DEPTH),
                event_notify: Notify::new(),
            }),
        }
    }

    /// Name of the underlying granted hardware device.
    pub fn device_name(&self) -> DeviceName {
        self.inner.device
    }

    /// The persistent provider slot requests travel through.
    pub fn slot(&self) -> &ProviderSlot<AudioDriverRequest> {
        &self.inner.slot
    }

    /// Publishes an unsolicited hardware event from the active plugin runner.
    ///
    /// Never blocks: if the bounded queue is full, the oldest event is dropped
    /// so the plugin's event pump cannot stall.
    pub fn push_event(&self, event: AudioEvent) {
        if self.inner.events.push(event).is_err() {
            let _ = self.inner.events.pop();
            let _ = self.inner.events.push(event);
        }
        self.inner.event_notify.notify_one();
    }

    async fn call<T>(
        &self,
        build: impl FnOnce(oneshot::Sender<AudioResult<T>>) -> AudioDriverRequest,
    ) -> AudioResult<T> {
        let (reply, answer) = oneshot::channel();
        self.inner
            .slot
            .send(build(reply))
            .await
            .map_err(map_provider_error)?;
        answer
            .await
            .unwrap_or(Err(AudioError::Transport(IoError::DeviceFault)))
    }
}

const fn map_provider_error(error: ProviderError) -> AudioError {
    match error {
        ProviderError::Unavailable | ProviderError::Closed | ProviderError::Full => {
            AudioError::Transport(IoError::DeviceFault)
        }
    }
}

impl PlaybackDevice for PluginPlaybackDevice {
    fn stream_topology(&self) -> &StreamList {
        &self.inner.streams
    }

    async fn jacks(&self) -> AudioResult<JackList> {
        Ok(JackList::new())
    }

    async fn channel_maps(&self) -> AudioResult<ChannelMapList> {
        Ok(ChannelMapList::new())
    }

    async fn set_params(&self, stream: StreamId, params: PcmParams) -> AudioResult<()> {
        self.call(|reply| AudioDriverRequest::SetParams {
            stream,
            params,
            reply,
        })
        .await
    }

    async fn prepare(&self, stream: StreamId) -> AudioResult<()> {
        self.call(|reply| AudioDriverRequest::Prepare { stream, reply })
            .await
    }

    async fn start(&self, stream: StreamId) -> AudioResult<()> {
        self.call(|reply| AudioDriverRequest::Start { stream, reply })
            .await
    }

    async fn stop(&self, stream: StreamId) -> AudioResult<()> {
        self.call(|reply| AudioDriverRequest::Stop { stream, reply })
            .await
    }

    async fn release(&self, stream: StreamId) -> AudioResult<()> {
        self.call(|reply| AudioDriverRequest::Release { stream, reply })
            .await
    }

    async fn write<'a>(&'a self, stream: StreamId, period: &'a [u8]) -> AudioResult<XferStatus> {
        let copy = period.to_vec();
        self.call(|reply| AudioDriverRequest::Write {
            stream,
            period: copy,
            reply,
        })
        .await
    }

    async fn next_event(&self) -> AudioResult<AudioEvent> {
        loop {
            let waiter = self.inner.event_notify.notified();
            if let Ok(event) = self.inner.events.pop() {
                return Ok(event);
            }
            waiter.await;
        }
    }
}

/// Persistent kernel-side state for the plugin-backed audio provider slot.
///
/// Installed on first `install-audio-provider` when no in-kernel audio device
/// (`virtio-snd`) is present; subsequent driver restarts replace the sender in
/// [`Self::slot`] while keeping the [`AudioService`](crate::AudioService) and
/// its playback/event tasks alive.
#[derive(Clone)]
pub struct PluginAudioSlot {
    slot: ProviderSlot<AudioDriverRequest>,
    device: Arc<Mutex<Option<PluginPlaybackDevice>>>,
}

impl Default for PluginAudioSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl PluginAudioSlot {
    pub fn new() -> Self {
        Self {
            slot: ProviderSlot::new(),
            device: Arc::new(Mutex::new(None)),
        }
    }

    /// The persistent provider slot every audio-driver generation attaches to.
    pub fn slot(&self) -> &ProviderSlot<AudioDriverRequest> {
        &self.slot
    }

    /// Whether a plugin-backed audio device has already been registered.
    pub fn is_installed(&self) -> bool {
        self.device.lock().is_some()
    }

    /// Returns the registered plugin playback device, if installed.
    pub fn device(&self) -> Option<PluginPlaybackDevice> {
        self.device.lock().clone()
    }

    /// Publishes `streams` for `device_name` on first install, or returns the
    /// existing [`PluginPlaybackDevice`] on restart so the running
    /// [`AudioService`](crate::AudioService) keeps serving transparently.
    ///
    /// Returns `(device, first_install)`.
    pub fn register(
        &self,
        device_name: DeviceName,
        streams: StreamList,
    ) -> (PluginPlaybackDevice, bool) {
        let mut guard = self.device.lock();
        if let Some(existing) = guard.as_ref() {
            return (existing.clone(), false);
        }
        let created = PluginPlaybackDevice::new(device_name, streams, self.slot.clone());
        *guard = Some(created.clone());
        (created, true)
    }
}

#[cfg(test)]
mod tests {
    use futures_lite::future::block_on;
    use helios_hal::audio::{
        AudioError, AudioEvent, PcmParams, PlaybackDevice, SampleFormat, SampleFormats, SampleRate,
        SampleRates, StreamDirection, StreamId, StreamInfo, StreamList, XferStatus,
    };
    use helios_hal::io::IoError;

    use super::{AudioDriverRequest, PluginAudioSlot};
    use crate::{DeviceName, provider_channel};

    fn test_streams() -> StreamList {
        let mut list = StreamList::new();
        list.push(StreamInfo {
            id: StreamId::new(0),
            direction: StreamDirection::Playback,
            formats: SampleFormats::new().with(SampleFormat::S16),
            rates: SampleRates::new().with(SampleRate::Hz48000),
            channels_min: 2,
            channels_max: 2,
        });
        list
    }

    fn test_params() -> PcmParams {
        PcmParams {
            rate: SampleRate::Hz48000,
            channels: 2,
            format: SampleFormat::S16,
            buffer_bytes: 4 * 1920,
            period_bytes: 1920,
        }
    }

    #[test]
    fn plugin_playback_device_serves_lifecycle_and_survives_restart() {
        let audio_slot = PluginAudioSlot::new();
        let name = DeviceName::new("pci:0000:00:1b.0").expect("valid device name");
        let (device, first) = audio_slot.register(name, test_streams());
        assert!(first);
        assert!(audio_slot.is_installed());
        assert_eq!(device.device_name(), name);
        assert_eq!(device.stream_topology().len(), 1);

        // Generation 1 serves configure + prepare + start + write + stop + release.
        let (tx1, rx1) = provider_channel(8);
        audio_slot.slot().replace(tx1);
        let period = alloc::vec![0x5a_u8; 1920];

        block_on(async {
            let client = async {
                device
                    .set_params(StreamId::new(0), test_params())
                    .await
                    .expect("set_params");
                device.prepare(StreamId::new(0)).await.expect("prepare");
                device.start(StreamId::new(0)).await.expect("start");
                let status = device
                    .write(StreamId::new(0), &period)
                    .await
                    .expect("write");
                assert_eq!(status.latency_bytes, 1920);
                device.stop(StreamId::new(0)).await.expect("stop");
                device.release(StreamId::new(0)).await.expect("release");
            };
            let driver = async {
                match rx1.recv().await.expect("set_params") {
                    AudioDriverRequest::SetParams { reply, .. } => {
                        let _ = reply.send(Ok(()));
                    }
                    _ => panic!("expected SetParams"),
                }
                match rx1.recv().await.expect("prepare") {
                    AudioDriverRequest::Prepare { reply, .. } => {
                        let _ = reply.send(Ok(()));
                    }
                    _ => panic!("expected Prepare"),
                }
                match rx1.recv().await.expect("start") {
                    AudioDriverRequest::Start { reply, .. } => {
                        let _ = reply.send(Ok(()));
                    }
                    _ => panic!("expected Start"),
                }
                match rx1.recv().await.expect("write") {
                    AudioDriverRequest::Write {
                        period: received,
                        reply,
                        ..
                    } => {
                        assert_eq!(received.len(), 1920);
                        let _ = reply.send(Ok(XferStatus {
                            latency_bytes: 1920,
                        }));
                    }
                    _ => panic!("expected Write"),
                }
                match rx1.recv().await.expect("stop") {
                    AudioDriverRequest::Stop { reply, .. } => {
                        let _ = reply.send(Ok(()));
                    }
                    _ => panic!("expected Stop"),
                }
                match rx1.recv().await.expect("release") {
                    AudioDriverRequest::Release { reply, .. } => {
                        let _ = reply.send(Ok(()));
                    }
                    _ => panic!("expected Release"),
                }
            };
            futures::future::join(client, driver).await;
        });

        // Simulate plugin crash: drop receiver -> next request fails cleanly with DeviceFault.
        drop(rx1);
        block_on(async {
            let err = device
                .write(StreamId::new(0), &period)
                .await
                .expect_err("dead provider returns DeviceFault");
            assert_eq!(err, AudioError::Transport(IoError::DeviceFault));
        });

        // Supervisor restarts plugin: second register returns `first = false` and replaces slot.
        let (restarted, first_again) = audio_slot.register(name, test_streams());
        assert!(!first_again);
        let (tx2, rx2) = provider_channel(8);
        audio_slot.slot().replace(tx2);

        restarted.push_event(AudioEvent::PeriodElapsed(StreamId::new(0)));
        block_on(async {
            assert_eq!(
                device.next_event().await.expect("event delivered"),
                AudioEvent::PeriodElapsed(StreamId::new(0))
            );
            let client = async {
                let status = device
                    .write(StreamId::new(0), &period)
                    .await
                    .expect("write succeeds after restart");
                assert_eq!(status.latency_bytes, 3840);
            };
            let driver = async {
                match rx2.recv().await.expect("write after restart") {
                    AudioDriverRequest::Write { reply, .. } => {
                        let _ = reply.send(Ok(XferStatus {
                            latency_bytes: 3840,
                        }));
                    }
                    _ => panic!("expected Write"),
                }
            };
            futures::future::join(client, driver).await;
        });
    }
}
