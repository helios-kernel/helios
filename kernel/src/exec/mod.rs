//! Cooperative async execution and time-related primitives.
//!
//! `executor` and `task` carry the per-CPU run-queue executor and
//! its task-spawning surface. `idle` holds the per-processor
//! haltpoll handshake behind `Executor::park_until_work`. `freeze`
//! holds every processor at a scheduler boundary. `sync`
//! provides async-aware mutex /
//! rwlock / notify primitives. `timer` exposes the timer handle over
//! each processor's timer base and the Sleep future, whose state lives
//! in the sleep and is linked into a base's `wheel`, the timing wheel. `time` provides the kernel monotonic
//! clock.
//! `compaction` runs the periodic memory-pressure scan; `observer`
//! collects perf counters and tracing samples.

mod compaction;
mod executor;
mod freeze;
mod hotplug;
mod idle;
mod in_flight;
mod lifecycle;
mod observer;
pub(crate) mod phases;
mod ready;
mod sequence;
use helios_sync as sync;
mod task;
mod time;
mod timeline;
mod timer;
mod wheel;

pub use compaction::{
    CompactionBudget, CompactionPolicy, CompactionReport, CompactionTarget, Compactor,
    PressureLevel,
};
#[cfg(test)]
pub(crate) use executor::executor_test_guard;
pub use executor::{
    Executor, ExecutorRunStats, InstanceSpawner, JoinHandle, LocalJoinHandle, PinnedSpawnError,
    PinnedTasks, READY_BATCH_TASKS, Spawner, TaskCapacityError, TaskFunding,
};
pub(crate) use executor::{
    ProcessorBusySampler, TaskHome, machine_processor_activity_totals, task_arena_bytes,
};
pub(crate) use freeze::FreezeHandle;
pub use freeze::{FreezeError, FrozenMachine};
pub use idle::IdleOutcome;
pub use in_flight::InFlight;
pub(crate) use lifecycle::ProcessorStep;
pub use lifecycle::{
    OfflineError, OfflineRefusal, OnlineError, OnlineSet, ProcessorControl, ProcessorLifecycle,
    online_processor_count,
};
pub use observer::{
    DEFAULT_PERF_METRIC_CAPACITY, DEFAULT_PROFILE_STACK_CAPACITY, DEFAULT_TRACE_HISTORY_CAPACITY,
    FoldedProfileSample, MAX_FILTER_PREFIX_BYTES, MAX_FILTER_PREFIXES, MachineObservation,
    NoObservation, ObservationScope, OwnInstance, PerfMetricFilter, PerfMetricHistory,
    PerfMetricSample, PerfSample, PrefixSet, PrefixSetError, ProfileFilter, ProfileHistory,
    ProfileScope, ProfileSink, SubtreeObservation, TraceCursorPage, TraceEvent, TraceField,
    TraceFilter, TraceHistory, TraceLevel, TraceLog, TraceValue, matches_perf_metric_filter,
    matches_profile_filter, matches_trace_filter, parse_console_text,
};
pub use ready::ReadyLink;
pub use sequence::SequenceSignal;
pub use sync::{
    Mutex, MutexGuard, Notified, Notify, NotifyWaiter, OwnedRawMutexLease, OwnedRawRwLockReadLease,
    OwnedRawRwLockWriteLease, ProgressChanged, ProgressMark, ProgressSignal, RawMutex,
    RawMutexLease, RawRwLock, RawRwLockReadLease, RawRwLockWriteLease, RwLock, RwLockReadGuard,
    RwLockWriteGuard,
};
pub(crate) use task::box_outlined;
pub use task::{YieldNow, yield_now};
pub use time::{
    KernelClock, UptimeClock, WallClock, elapsed_millis, monotonic_nanos, wall_clock_offset_nanos,
};
pub use timer::{GUEST_TIME_SLICE, Sleep, Timer};

pub use timeline::{
    SharedTimeline, SignalTimeline, Timeline, TimelineError, TimelinePoint, TimelineSource,
    wait_timelines,
};
