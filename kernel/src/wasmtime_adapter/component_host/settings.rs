//! What a caller may do through `helios:system/settings`, decided once for
//! both worlds.
//!
//! Both worlds link the interface, and every program is linked against it
//! (linkage is cached per binary while authority belongs to the instance),
//! so the refusal happens at the call. Each host function reaches the
//! kernel through one function here, which reads the caller's
//! [`crate::ProcessAuthority`] and answers in kernel types.
//!
//! Two kinds of call:
//! - `write` changes the machine and is refused with
//!   [`WriteRefusal::Denied`], before the name is looked up, unless the
//!   caller holds [`WriteSettingsCap`].
//! - `list` and `read` are answered for every caller. A setting is machine
//!   policy rather than any instance's data, and a program can already
//!   learn a limit from its effect.
//!
//! Concurrency: everything here runs on the task that owns the store and
//! reads the store's own authority, which no other processor changes. The
//! settings themselves are single atomic words; see [`crate::Settings`].
//!
//! The listing and a single row cross the boundary as the views below. Their
//! text is the kernel's own `&'static str`, lowered by reference, so a call
//! allocates nothing per row on the kernel heap, and the one list `list`
//! hands back is bounded by the kernel's own list, never by the guest. The
//! views name the interface's records by their component model shape, as
//! `filters` does, so they are written once for both worlds.

use alloc::vec::Vec;

use helios_hal::cpu::Cpu;
use wasmtime::component::{ComponentType, Lift, Lower};

use crate::{
    ComponentHostNetwork, SETTING_COUNT, SettingEntry, SettingUnit, SettingValue,
    SettingWriteError, WriteSettingsCap,
};

use super::StoreData;

/// Why `write` changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WriteRefusal {
    /// The caller does not hold the right to write settings.
    Denied,
    /// The caller may write, and the kernel refused this write.
    Setting(SettingWriteError),
}

/// The proof that the caller may write settings.
fn write_settings<CpuImpl, Net, StorageImpl, VsockImpl>(
    data: &StoreData<CpuImpl, Net, StorageImpl, VsockImpl>,
) -> Result<WriteSettingsCap, WriteRefusal>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    data.process_authority()
        .derive_write_settings_cap()
        .map_err(|_| WriteRefusal::Denied)
}

/// `settings.list`.
pub(super) fn list<CpuImpl, Net, StorageImpl, VsockImpl>(
    data: &StoreData<CpuImpl, Net, StorageImpl, VsockImpl>,
) -> [SettingEntry; SETTING_COUNT]
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    data.runtime_state.settings().entries()
}

/// `settings.read`, after the name is decoded.
pub(super) fn read<CpuImpl, Net, StorageImpl, VsockImpl>(
    data: &StoreData<CpuImpl, Net, StorageImpl, VsockImpl>,
    name: &str,
) -> Option<SettingEntry>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    data.runtime_state.settings().read_by_name(name)
}

/// `settings.write`, after the name is decoded.
pub(super) fn write<CpuImpl, Net, StorageImpl, VsockImpl>(
    data: &StoreData<CpuImpl, Net, StorageImpl, VsockImpl>,
    name: &str,
    value: SettingValue,
) -> Result<SettingValue, WriteRefusal>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let proof = write_settings(data)?;
    data.runtime_state
        .settings()
        .write_by_name(&proof, name, value)
        .map_err(WriteRefusal::Setting)
}

/// `helios:system/settings.unit`.
///
/// `Copy` because the derived `Lower` reads the discriminant through a
/// reference.
#[derive(Clone, Copy, ComponentType, Lower)]
#[component(enum)]
#[repr(u8)]
pub(super) enum UnitView {
    #[component(name = "count")]
    Count,
    #[component(name = "bytes")]
    Bytes,
}

/// `helios:system/settings.value`.
#[derive(ComponentType, Lift, Lower)]
#[component(variant)]
pub(super) enum ValueView {
    #[component(name = "count")]
    Count(u64),
    #[component(name = "bytes")]
    Bytes(u64),
}

/// `helios:system/settings.setting`.
#[derive(ComponentType, Lower)]
#[component(record)]
pub(super) struct SettingView {
    name: &'static str,
    description: &'static str,
    value: ValueView,
}

/// `helios:system/settings.write-error`.
#[derive(ComponentType, Lower)]
#[component(variant)]
pub(super) enum WriteErrorView {
    #[component(name = "denied")]
    Denied,
    #[component(name = "unknown")]
    Unknown,
    #[component(name = "unit-mismatch")]
    UnitMismatch(UnitView),
}

impl From<SettingUnit> for UnitView {
    fn from(unit: SettingUnit) -> Self {
        match unit {
            SettingUnit::Count => Self::Count,
            SettingUnit::Bytes => Self::Bytes,
        }
    }
}

impl From<SettingValue> for ValueView {
    fn from(value: SettingValue) -> Self {
        match value {
            SettingValue::Count(amount) => Self::Count(amount),
            SettingValue::Bytes(amount) => Self::Bytes(amount),
        }
    }
}

impl From<ValueView> for SettingValue {
    fn from(value: ValueView) -> Self {
        match value {
            ValueView::Count(amount) => Self::Count(amount),
            ValueView::Bytes(amount) => Self::Bytes(amount),
        }
    }
}

impl From<SettingEntry> for SettingView {
    fn from(entry: SettingEntry) -> Self {
        Self {
            name: entry.name,
            description: entry.description,
            value: entry.value.into(),
        }
    }
}

impl From<WriteRefusal> for WriteErrorView {
    fn from(refusal: WriteRefusal) -> Self {
        match refusal {
            WriteRefusal::Denied => Self::Denied,
            WriteRefusal::Setting(SettingWriteError::Unknown) => Self::Unknown,
            WriteRefusal::Setting(SettingWriteError::UnitMismatch { holds }) => {
                Self::UnitMismatch(holds.into())
            }
        }
    }
}

/// The listing as the one list the call hands back.
pub(super) fn listing<CpuImpl, Net, StorageImpl, VsockImpl>(
    data: &StoreData<CpuImpl, Net, StorageImpl, VsockImpl>,
) -> Vec<SettingView>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    list(data).into_iter().map(SettingView::from).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wasmtime_adapter::component_host::service::test_store::{
        TestStoreData, store_data_authorized,
    };
    use crate::{
        DescriptorLimit, DescriptorLimitSetting, ProcessAuthority, Setting, SettingsAuthorityRights,
    };

    /// A store whose instance holds `rights`.
    fn store(rights: SettingsAuthorityRights) -> TestStoreData {
        let mut authority = ProcessAuthority::empty();
        if !rights.is_empty() {
            authority.grant_settings_rights(rights);
        }
        store_data_authorized(authority, |_| {})
    }

    fn ordinary() -> TestStoreData {
        store(SettingsAuthorityRights::empty())
    }

    fn holder() -> TestStoreData {
        store(SettingsAuthorityRights::WRITE)
    }

    #[test]
    fn a_write_without_the_right_is_refused_before_the_name_is_looked_up() {
        let program = ordinary();

        // No setting has this name, so were the authority check not first
        // the answer would be `Setting(Unknown)`.
        assert_eq!(
            write(&program, "no.such-setting", SettingValue::Count(1)),
            Err(WriteRefusal::Denied)
        );
        assert_eq!(
            write(&program, "no.such-setting", SettingValue::Bytes(1)),
            Err(WriteRefusal::Denied)
        );

        // A holder is let through to the lookup, which is what
        // distinguishes the two answers.
        assert_eq!(
            write(&holder(), "no.such-setting", SettingValue::Count(1)),
            Err(WriteRefusal::Setting(SettingWriteError::Unknown))
        );
    }

    #[test]
    fn a_holder_writes_and_is_told_the_value_it_replaced() {
        let program = holder();
        let state = program.runtime_state.settings();

        assert_eq!(
            write(
                &program,
                "process.descriptor-limit",
                SettingValue::Count(64)
            ),
            Ok(SettingValue::Count(1024))
        );
        assert_eq!(
            state.get::<DescriptorLimitSetting>(),
            DescriptorLimit::new(64),
            "the write reached the value new processes read"
        );
        assert_eq!(
            read(&program, "process.descriptor-limit").map(|entry| entry.value),
            Some(SettingValue::Count(64))
        );
        assert_eq!(
            write(&program, "process.descriptor-limit", SettingValue::Count(8)),
            Ok(SettingValue::Count(64)),
            "each write answers the value it displaced"
        );
    }

    #[test]
    fn a_write_of_another_unit_is_refused_and_changes_nothing() {
        let program = holder();

        assert_eq!(
            write(
                &program,
                "process.descriptor-limit",
                SettingValue::Bytes(64)
            ),
            Err(WriteRefusal::Setting(SettingWriteError::UnitMismatch {
                holds: SettingUnit::Count
            }))
        );
        assert_eq!(
            program
                .runtime_state
                .settings()
                .get::<DescriptorLimitSetting>(),
            DescriptorLimit::DEFAULT
        );
    }

    #[test]
    fn list_shows_the_machine_settings_with_their_units_and_values() {
        use crate::{CompilerMaxInputBytesSetting, RandomBytesLimitSetting};

        let program = ordinary();
        let expected_storage = crate::MemoryStorageSetting::initial();

        use crate::process::{BufferedExecOutputLimitSetting, ComponentHandleLimitSetting};

        assert_eq!(
            list(&program),
            [
                SettingEntry {
                    name: "process.descriptor-limit",
                    description: DescriptorLimitSetting::DESCRIPTION,
                    value: SettingValue::Count(1024),
                },
                SettingEntry {
                    name: "fs.memory-storage",
                    description: crate::MemoryStorageSetting::DESCRIPTION,
                    value: SettingValue::Bytes(expected_storage),
                },
                SettingEntry {
                    name: "compiler.max-input-bytes",
                    description: CompilerMaxInputBytesSetting::DESCRIPTION,
                    value: SettingValue::Bytes(crate::DEFAULT_COMPILER_MAX_INPUT_BYTES),
                },
                SettingEntry {
                    name: "random.max-bytes",
                    description: RandomBytesLimitSetting::DESCRIPTION,
                    value: SettingValue::Bytes(RandomBytesLimitSetting::DEFAULT),
                },
                SettingEntry {
                    name: "process.max-component-handles",
                    description: ComponentHandleLimitSetting::DESCRIPTION,
                    value: SettingValue::Count(ComponentHandleLimitSetting::DEFAULT_LIMIT as u64),
                },
                SettingEntry {
                    name: "programs.max-buffered-exec-bytes",
                    description: BufferedExecOutputLimitSetting::DESCRIPTION,
                    value: SettingValue::Bytes(
                        BufferedExecOutputLimitSetting::DEFAULT_LIMIT as u64,
                    ),
                },
            ]
        );
        let views = listing(&program);
        assert_eq!(views.len(), SETTING_COUNT);
        assert_eq!(views[0].name, "process.descriptor-limit");
        assert_eq!(views[0].description, DescriptorLimitSetting::DESCRIPTION);
        assert!(matches!(views[0].value, ValueView::Count(1024)));
        assert_eq!(views[1].name, "fs.memory-storage");
        assert_eq!(
            views[1].description,
            crate::MemoryStorageSetting::DESCRIPTION
        );
        assert!(matches!(views[1].value, ValueView::Bytes(v) if v == expected_storage));
        assert_eq!(views[2].name, "compiler.max-input-bytes");
        assert_eq!(
            views[2].description,
            CompilerMaxInputBytesSetting::DESCRIPTION
        );
        assert!(matches!(
            views[2].value,
            ValueView::Bytes(crate::DEFAULT_COMPILER_MAX_INPUT_BYTES)
        ));
        assert_eq!(views[3].name, "random.max-bytes");
        assert_eq!(views[3].description, RandomBytesLimitSetting::DESCRIPTION);
        assert!(matches!(
            views[3].value,
            ValueView::Bytes(bytes) if bytes == RandomBytesLimitSetting::DEFAULT
        ));
        assert_eq!(views[4].name, "process.max-component-handles");
        assert_eq!(
            views[4].description,
            ComponentHandleLimitSetting::DESCRIPTION
        );
        assert!(matches!(
            views[4].value,
            ValueView::Count(n) if n == ComponentHandleLimitSetting::DEFAULT_LIMIT as u64
        ));
        assert_eq!(views[5].name, "programs.max-buffered-exec-bytes");
        assert_eq!(
            views[5].description,
            BufferedExecOutputLimitSetting::DESCRIPTION
        );
        assert!(matches!(
            views[5].value,
            ValueView::Bytes(n) if n == BufferedExecOutputLimitSetting::DEFAULT_LIMIT as u64
        ));
    }

    #[test]
    fn lowering_the_random_bytes_limit_setting_refuses_larger_random_calls() {
        use crate::RandomBytesLimitSetting;
        use crate::wasmtime_adapter::wasi::WasiAdapterTrap;
        use crate::wasmtime_adapter::wasi::bindings::random::{insecure, random};

        let mut program = holder();
        assert_eq!(
            random::Host::get_random_bytes(&mut program, 24)
                .expect("under default limit")
                .len(),
            24
        );
        assert_eq!(
            insecure::Host::get_insecure_random_bytes(&mut program, 24)
                .expect("under default limit")
                .len(),
            24
        );

        assert_eq!(
            write(&program, "random.max-bytes", SettingValue::Bytes(16)),
            Ok(SettingValue::Bytes(RandomBytesLimitSetting::DEFAULT))
        );

        assert_eq!(
            random::Host::get_random_bytes(&mut program, 16)
                .expect("at new limit")
                .len(),
            16
        );
        let secure_err = random::Host::get_random_bytes(&mut program, 17)
            .expect_err("one byte above lowered limit must trap");
        assert_eq!(
            secure_err.downcast_ref::<WasiAdapterTrap>(),
            Some(&WasiAdapterTrap::RandomBytesLimitExceeded { len: 17, limit: 16 })
        );

        assert_eq!(
            insecure::Host::get_insecure_random_bytes(&mut program, 16)
                .expect("at new limit")
                .len(),
            16
        );
        let insecure_err = insecure::Host::get_insecure_random_bytes(&mut program, 17)
            .expect_err("one byte above lowered limit must trap");
        assert_eq!(
            insecure_err.downcast_ref::<WasiAdapterTrap>(),
            Some(&WasiAdapterTrap::RandomBytesLimitExceeded { len: 17, limit: 16 })
        );
    }

    #[test]
    fn a_read_needs_no_right() {
        let program = ordinary();
        let state = program.runtime_state.settings();

        // The listing is the kernel's whole list, and each row reads back
        // by its name, for a caller that holds no right at all.
        assert_eq!(list(&program), state.entries());
        for entry in list(&program) {
            assert_eq!(read(&program, entry.name), Some(entry));
        }
        assert_eq!(listing(&program).len(), SETTING_COUNT);
        assert_eq!(read(&program, "no.such-setting"), None);
    }

    #[test]
    fn a_refusal_is_rendered_with_the_unit_the_setting_holds() {
        assert!(matches!(
            WriteErrorView::from(WriteRefusal::Denied),
            WriteErrorView::Denied
        ));
        assert!(matches!(
            WriteErrorView::from(WriteRefusal::Setting(SettingWriteError::Unknown)),
            WriteErrorView::Unknown
        ));
        assert!(matches!(
            WriteErrorView::from(WriteRefusal::Setting(SettingWriteError::UnitMismatch {
                holds: SettingUnit::Bytes
            })),
            WriteErrorView::UnitMismatch(UnitView::Bytes)
        ));
    }

    #[test]
    fn a_value_keeps_its_unit_and_amount_across_the_boundary() {
        for value in [
            SettingValue::Count(0),
            SettingValue::Count(u64::MAX),
            SettingValue::Bytes(4096),
        ] {
            assert_eq!(SettingValue::from(ValueView::from(value)), value);
        }
    }
}
