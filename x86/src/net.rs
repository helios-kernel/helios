//! virtio-net over PCI for the x86 backend.
//!
//! Discovery, BAR mapping and MSI-X binding live in [`crate::pci`]; this
//! module only adapts the shared `helios-virtio` driver onto the kernel
//! `NetworkDevice` contract and installs the network service.
//!
//! Concurrency contract: the device is brought up on the bootstrap
//! processor before interrupts are unmasked; its configuration message
//! targets that processor's local APIC, and queue pair `i`'s message
//! processor `i`'s. Afterwards the driver is shared across processors
//! through `Arc` and is internally synchronised. A pair's message is
//! retargeted only by `steer_queue_pair`, which the network service
//! calls from a processor lifecycle step — one at a time, under the
//! lifecycle's transition lock.

extern crate alloc;

use alloc::sync::Arc;

use helios_hal::dma::DmaSpaceMark;
use helios_hal::io::{IoError, IoResult};
use helios_hal::watchdog::Watchdog;
use helios_kernel::{
    ExternalInterruptHandler, InterfaceCapabilities, InterfaceEventMark, Kernel, LinkState,
    NetworkDevice,
};
use helios_virtio::{DeviceType, VirtioNetDevice, VirtioPciTransport};
use pci_types::PciAddress;

use helios_hal::cpu::{Cpu, ProcessorId};

use crate::X86Cpu;
use crate::debug_state::RuntimeState;
use crate::iommu::X86DmaPool;
use crate::pci::{MsixMessage, MsixTable, PciRoot, VirtioFunctions};

pub(crate) type X86VirtioNetDevice = VirtioNetDevice<VirtioPciTransport<X86DmaPool>>;

#[derive(Clone)]
pub(crate) struct VirtioNetworkDevice {
    inner: Arc<X86VirtioNetDevice>,
    /// Which of the device's MSI-X messages this handle answers.
    ///
    /// The device is shared; the role is not. One clone per message is
    /// registered in the interrupt routing table, so dispatch is a table
    /// lookup and the handler knows what it was woken for without
    /// scanning anything.
    role: InterruptRole,
    /// Where each queue pair's message is delivered, for steering.
    messages: PairMessages,
}

impl VirtioNetworkDevice {
    pub(crate) fn device(&self) -> &Arc<X86VirtioNetDevice> {
        &self.inner
    }
}

/// The MSI-X entries the queue pairs raise, and how to point one at a
/// processor.
#[derive(Clone)]
struct PairMessages {
    cpu: X86Cpu,
    table: MsixTable,
    /// Entries with a pair of their own, after the configuration entry:
    /// pair `i < steered` raises entry `1 + i`, and the pairs past them
    /// share the last one (`MsixBinding::per_queue_pair`).
    steered: usize,
}

impl PairMessages {
    /// Points `pair`'s message at `processor`'s local APIC.
    ///
    /// A pair past the table's own entries shares the last entry with
    /// the pair that entry is named for (`steered - 1`), and the entry
    /// follows that pair: the shared tail cannot follow one of its pairs
    /// without moving the others. With no entry of its own at all
    /// (`steered == 0`) the function has one shared message, delivered
    /// to the bootstrap processor, which never goes offline.
    fn steer(&self, pair: usize, processor: ProcessorId) {
        if pair >= self.steered {
            return;
        }
        self.table.retarget(
            1 + pair as u16,
            MsixMessage {
                vector: crate::exceptions::NETWORK_QUEUE_INTERRUPT_VECTORS[pair],
                destination_apic_id: self.cpu.apic_id_of_processor(processor),
            },
        );
    }
}

/// What a network interrupt message means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InterruptRole {
    /// A configuration change — a carrier transition, in practice.
    Configuration,
    /// One queue pair's completions, delivered by MSI-X straight to the
    /// processor whose shard drains that pair. Nothing has to be woken:
    /// the message already arrived where the work is.
    QueuePair(usize),
}

/// The PCI function that carries the platform's virtio-net device.
pub(crate) fn discover(virtio: &VirtioFunctions) -> Option<PciAddress> {
    virtio.find_virtio_function(DeviceType::Network)
}

/// The PCI function a virtio device is brought up on, and the DMA pool
/// its rings are allocated from.
pub(crate) struct PciFunction<'a> {
    pub(crate) root: &'a PciRoot,
    pub(crate) address: PciAddress,
    pub(crate) dma: X86DmaPool,
}

/// Where a device's fallback MSI-X message is delivered: the vector it
/// raises and the local APIC that takes it.
pub(crate) struct MsixDelivery {
    pub(crate) vector: u8,
    pub(crate) destination_apic_id: u32,
}

/// Brings up the virtio-net function and installs the kernel network
/// service on top of it.
pub(crate) fn install<WatchdogImpl, MeasuredBootImpl>(
    cpu: &X86Cpu,
    kernel: &Kernel<X86Cpu, WatchdogImpl, MeasuredBootImpl>,
    function: PciFunction<'_>,
    delivery: MsixDelivery,
    debug_state: &RuntimeState,
) -> NetworkInterrupts
where
    WatchdogImpl: Watchdog + Clone,
    MeasuredBootImpl: helios_hal::measured_boot::MeasuredBoot,
{
    // One message per queue pair, each delivered to the local APIC of
    // the processor whose shard drains that pair, plus one for
    // configuration changes. This is the point of the whole steering
    // path: a flow the device puts on pair `i` raises an interrupt on
    // the processor that already owns the socket.
    //
    // How many of those the machine actually gets is the device's
    // decision, not ours. QEMU sizes a virtio-net function's MSI-X
    // table from the queue pairs it was configured with — a
    // single-queue device offers four entries — so a host with more
    // processors than the device has table entries steers as far as the
    // table goes and no further. Sizing this from the processor count
    // alone is what made a default `virtio-net-pci` panic the kernel
    // during bring-up.
    //
    // The table says how many entries there are, not how the device
    // spends them: it points each of its virtqueues at one, and the
    // control queue sits past every pair. So the entries are handed out
    // per queue pair rather than per virtqueue, and every entry
    // programmed below gets a route — an entry the device can select
    // but the routing table does not know is a kernel panic the first
    // time that queue completes.
    let PciFunction {
        root: pci,
        address,
        dma,
    } = function;
    let MsixDelivery {
        vector,
        destination_apic_id,
    } = delivery;
    let queue_vectors = crate::exceptions::NETWORK_QUEUE_INTERRUPT_VECTORS;
    let table_entries = pci.msix_table_size(address).unwrap_or_else(|| {
        panic!("virtio-net function {address} was discovered without an MSI-X capability")
    });
    let steerable = usize::from(table_entries).saturating_sub(1);
    let steered = cpu
        .processor_count()
        .min(queue_vectors.len())
        .min(steerable);
    let mut messages = [MsixMessage {
        vector,
        destination_apic_id,
    }; crate::exceptions::MAX_NETWORK_QUEUE_VECTORS + 1];
    for (index, message) in messages[1..=steered].iter_mut().enumerate() {
        *message = MsixMessage {
            vector: queue_vectors[index],
            destination_apic_id: cpu.apic_id_of_processor(ProcessorId::new(index as u16)),
        };
    }
    let table = pci.bind_msix_vectors(address, &messages[..=steered]);
    let msix = table.first_entry();
    let pair_messages = PairMessages {
        cpu: cpu.clone(),
        table,
        steered,
    };
    // A table with nothing left over after the configuration entry
    // cannot steer at all: every structure of the function shares the
    // one message, which is what `shared` describes.
    let binding = if steered == 0 {
        helios_virtio::MsixBinding::shared(msix)
    } else {
        helios_virtio::MsixBinding::per_queue_pair(
            msix,
            msix + 1,
            u16::try_from(steered).unwrap_or_else(|_| panic!("{steered} queue vectors exceed u16")),
        )
    };
    // The pair budget is the processor count: every activated pair is
    // drained by the one packet pump its owning processor runs, so a
    // device advertising more pairs than the machine has processors is
    // clamped to what has a pump rather than left to collect frames
    // nobody drains.
    let pair_budget = helios_virtio::QueuePairBudget::new(cpu.processor_count());
    let device =
        helios_virtio::net_from_pci(&pci.access(), address, pci, dma, Some(binding), pair_budget)
            .unwrap_or_else(|error| {
                panic!("failed to initialize the virtio-net function at {address}: {error}")
            });
    let device = Arc::new(device);
    let queue_pairs = device.queue_pair_count();
    let configuration = VirtioNetworkDevice {
        inner: device.clone(),
        role: InterruptRole::Configuration,
        messages: pair_messages.clone(),
    };
    kernel.install_network_interface(debug_state, configuration.clone());
    tracing::info!(
        pair_budget = pair_budget.get(),
        queue_pairs,
        msix_queue_entries = steered,
        steered_queue_pairs = steered.min(queue_pairs),
        config_vector = vector,
        "virtio network online transport=pci function={address}"
    );
    NetworkInterrupts {
        // Every entry programmed above, not only the ones this device's
        // queue pairs claim: the device decides which entry each of its
        // virtqueues raises, and its control queue's group sits past the
        // pairs. A message on an entry with no route is fatal, and one
        // that names a pair the device does not have is normalised back
        // onto a real pair by the driver.
        queues: (0..steered)
            .map(|pair_idx| {
                (
                    queue_vectors[pair_idx],
                    VirtioNetworkDevice {
                        inner: device.clone(),
                        role: InterruptRole::QueuePair(pair_idx),
                        messages: pair_messages.clone(),
                    },
                )
            })
            .collect(),
        configuration,
    }
}

/// Every interrupt message the network device raises, with the IDT
/// vector each one arrives on.
pub(crate) struct NetworkInterrupts {
    pub(crate) queues: alloc::vec::Vec<(u8, VirtioNetworkDevice)>,
    pub(crate) configuration: VirtioNetworkDevice,
}

impl ExternalInterruptHandler for VirtioNetworkDevice {
    fn handle_interrupt(&self) {
        match self.role {
            InterruptRole::Configuration => self.inner.handle_configuration_interrupt(),
            InterruptRole::QueuePair(pair_idx) => self.inner.handle_interrupt_on(pair_idx),
        }
    }
}

impl NetworkDevice for VirtioNetworkDevice {
    type TxPayload = helios_virtio::TransportBuffer<VirtioPciTransport<X86DmaPool>>;

    fn transmit_payload(&self, bytes: usize) -> Result<Self::TxPayload, IoError> {
        self.inner.transmit_payload(bytes)
    }

    fn want_transmit_space(&self) -> DmaSpaceMark {
        self.inner.want_transmit_space()
    }

    fn transmit_space_mark(&self) -> DmaSpaceMark {
        self.inner.transmit_space_mark()
    }

    fn transmit_space_changed(
        &self,
        mark: DmaSpaceMark,
    ) -> impl core::future::Future<Output = ()> + Send + '_ {
        self.inner.transmit_space_changed(mark)
    }

    fn transmit_short_of_space(&self) -> bool {
        self.inner.transmit_short_of_space()
    }

    fn mac_address(&self) -> [u8; 6] {
        self.inner.mac_address()
    }

    fn max_frame_len(&self) -> usize {
        self.inner.max_frame_len()
    }

    fn queue_pair_count(&self) -> usize {
        self.inner.queue_pair_count()
    }

    fn set_active_queue_pairs(&self, pairs: usize) -> IoResult<()> {
        self.inner.set_active_queue_pairs(pairs)
    }

    /// Retargets the pair's MSI-X entry at `processor`'s local APIC, and
    /// records the owner the driver reports for the pair.
    fn steer_queue_pair(&self, pair: usize, processor: ProcessorId) {
        self.inner.steer_pair(pair, processor);
        self.messages.steer(pair, processor);
    }

    fn capabilities(&self) -> InterfaceCapabilities {
        self.inner.interface_capabilities()
    }

    fn link_state(&self) -> LinkState {
        self.inner.link_state()
    }

    fn try_receive_frames_immediate_on<Sink>(
        &self,
        queue_idx: usize,
        budget: usize,
        sink: Sink,
    ) -> Option<helios_virtio::RxDrain>
    where
        Sink: FnMut(&helios_virtio::RxFrame),
    {
        self.inner
            .try_receive_frames_immediate_on_pair(queue_idx, budget, sink)
    }

    fn try_transmit_scatter_immediate_on(
        &self,
        queue_idx: usize,
        frames: &[helios_kernel::TxFrameRef<'_>],
    ) -> Result<Option<usize>, IoError> {
        self.inner
            .try_transmit_scatter_immediate_on_pair(queue_idx, frames)
    }

    fn reclaim_transmit_completions_immediate_on(
        &self,
        queue_idx: usize,
        budget: usize,
    ) -> Result<Option<usize>, IoError> {
        self.inner
            .reclaim_transmit_completions_immediate_on_pair(queue_idx, budget)
    }

    fn event_mark(&self, queue_idx: usize) -> InterfaceEventMark {
        self.inner.interrupt_mark(queue_idx)
    }

    fn wait_for_event_since(
        &self,
        queue_idx: usize,
        mark: InterfaceEventMark,
    ) -> impl core::future::Future<Output = ()> + Send + '_ {
        // Not an `async fn`: the driver arms both listeners against
        // `mark` when this is called, and an `async fn` body would defer
        // that to the first poll, which is exactly the window the mark
        // exists to close.
        self.inner.wait_for_interrupt_since(queue_idx, mark)
    }

    fn queue_interrupts(&self, queue_idx: usize) -> u64 {
        self.inner.queue_interrupts(queue_idx)
    }

    fn rx_pool_stalls(&self, queue_idx: usize) -> u64 {
        self.inner.rx_pool_stalls(queue_idx)
    }

    fn rx_pool_free(&self, queue_idx: usize) -> u32 {
        self.inner.rx_pool_free(queue_idx)
    }

    fn rx_length_errors(&self, queue_idx: usize) -> u64 {
        self.inner.rx_length_errors(queue_idx)
    }
}
