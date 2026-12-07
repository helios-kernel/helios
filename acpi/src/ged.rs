//! ACPI Generic Event Devices (`ACPI0013`, ACPI 6.5 §5.6.9).
//!
//! Hardware-reduced ACPI platforms — including AArch64 VMMs such as Cloud
//! Hypervisor and QEMU `virt` — carry no FADT SCI or GPE blocks. Instead,
//! firmware declares one or more Generic Event Devices (`_HID = "ACPI0013"`),
//! each exposing its interrupt resource(s) through `_CRS` and an `_EVT(gsiv)`
//! control method that reads platform event status registers and executes
//! `Notify` on target devices (such as `ACPI0007` processor objects).
//!
//! Concurrency contract: discovery and [`GedDevices::run`] evaluate AML and
//! therefore run on the interpreter's one thread of control (`namespace`'s
//! contract), never from interrupt context.

use alloc::vec;
use alloc::vec::Vec;

use acpi::Handler;
use acpi::aml::AmlError;
use acpi::aml::namespace::{AmlName, NamespaceLevel, NamespaceLevelKind};
use acpi::aml::object::{Object, ObjectType};
use acpi::aml::resource::{self, InterruptTrigger, Resource};

use crate::namespace::{Interpreter, child};

/// `_HID` of an ACPI Generic Event Device (ACPI 6.5 §5.6.9).
const GED_HID: &str = "ACPI0013";

/// `_STA` bit 0: device is present (ACPI 6.5 §6.3.7, Table 6.17).
const STA_PRESENT: u64 = 1 << 0;
/// `_STA` bit 3: device is functioning properly (ACPI 6.5 §6.3.7, Table 6.17).
const STA_FUNCTIONING: u64 = 1 << 3;

/// Trigger mode of a GED interrupt from its `_CRS` interrupt descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GedTrigger {
    Edge,
    Level,
}

impl From<InterruptTrigger> for GedTrigger {
    fn from(trigger: InterruptTrigger) -> Self {
        match trigger {
            InterruptTrigger::Edge => Self::Edge,
            InterruptTrigger::Level => Self::Level,
        }
    }
}

/// One interrupt line served by a Generic Event Device's `_EVT` method.
#[derive(Clone, Debug, PartialEq)]
pub struct GedEvent {
    /// Absolute AML path of the `ACPI0013` device.
    pub device: AmlName,
    /// Absolute AML path of the device's `_EVT` method.
    pub evt_path: AmlName,
    /// Global System Interrupt Vector declared in `_CRS` and passed as `Arg0`
    /// to `_EVT` (ACPI 6.5 §5.6.9.2).
    pub gsiv: u32,
    /// Trigger mode declared in `_CRS`.
    pub trigger: GedTrigger,
}

/// Why Generic Event Device discovery or dispatch failed.
#[derive(Debug, thiserror::Error)]
pub enum GedError {
    #[error("evaluating {path} failed: {error:?}")]
    Aml { path: AmlName, error: AmlError },
    #[error("{path}._STA is a {typ:?}, not an integer")]
    StaNotInteger { path: AmlName, typ: ObjectType },
    #[error("GED device {device} declares no interrupt resource in _CRS")]
    MissingInterrupts { device: AmlName },
    #[error("GSIV {gsiv} is declared by both {first} and {second}")]
    DuplicateInterrupt {
        gsiv: u32,
        first: AmlName,
        second: AmlName,
    },
    #[error("GED device {device} defines no _EVT method")]
    MissingEvt { device: AmlName },
    #[error("{path} is a {typ:?}, where ACPI 6.5 §5.6.9 requires an _EVT method")]
    EvtNotAMethod { path: AmlName, typ: ObjectType },
    #[error("GSIV {gsiv} is not served by any discovered Generic Event Device")]
    UnknownInterrupt { gsiv: u32 },
    #[error("evaluating {path} for GSIV {gsiv} failed: {error:?}")]
    Method {
        gsiv: u32,
        path: AmlName,
        error: AmlError,
    },
}

/// All active Generic Event Device interrupts discovered in the AML namespace.
#[derive(Debug, Default)]
pub struct GedDevices {
    events: Vec<GedEvent>,
}

impl GedDevices {
    /// Discovers every enabled `ACPI0013` Generic Event Device in `interpreter`,
    /// validates its `_EVT` method, and decodes its `_CRS` interrupt resources.
    pub fn discover<H: Handler>(interpreter: &Interpreter<H>) -> Result<Self, GedError> {
        let mut device_paths = Vec::new();
        interpreter
            .namespace
            .lock()
            .traverse(|name, level: &NamespaceLevel| {
                if level.kind == NamespaceLevelKind::Device {
                    device_paths.push(name.clone());
                }
                Ok(true)
            })
            .map_err(|error| GedError::Aml {
                path: AmlName::root(),
                error,
            })?;

        let mut events: Vec<GedEvent> = Vec::new();
        for device in device_paths {
            let hid_path = child_path(&device, "_HID")?;
            let hid = interpreter
                .evaluate_if_present(hid_path.clone(), Vec::new())
                .map_err(|error| GedError::Aml {
                    path: hid_path,
                    error,
                })?;
            if !matches!(hid.as_deref(), Some(Object::String(value)) if value == GED_HID) {
                continue;
            }

            if !device_is_usable(interpreter, &device)? {
                tracing::debug!(%device, "disabled or absent ACPI0013 GED device skipped");
                continue;
            }

            let evt_path = verify_evt_method(interpreter, &device)?;
            let crs_path = child_path(&device, "_CRS")?;
            let crs = interpreter
                .evaluate(crs_path.clone(), Vec::new())
                .map_err(|error| GedError::Aml {
                    path: crs_path.clone(),
                    error,
                })?;
            let resources =
                resource::resource_descriptor_list(crs).map_err(|error| GedError::Aml {
                    path: crs_path,
                    error,
                })?;

            let before = events.len();
            for entry in resources {
                let Resource::Irq(irq) = entry else {
                    continue;
                };
                let trigger = GedTrigger::from(irq.trigger);
                for &gsiv in irq.irqs.as_slice() {
                    if let Some(existing) = events.iter().find(|event| event.gsiv == gsiv) {
                        return Err(GedError::DuplicateInterrupt {
                            gsiv,
                            first: existing.device.clone(),
                            second: device,
                        });
                    }
                    events.push(GedEvent {
                        device: device.clone(),
                        evt_path: evt_path.clone(),
                        gsiv,
                        trigger,
                    });
                }
            }
            if events.len() == before {
                return Err(GedError::MissingInterrupts { device });
            }
        }

        Ok(Self { events })
    }

    /// All discovered GED interrupt routes, in namespace traversal order.
    pub fn events(&self) -> &[GedEvent] {
        &self.events
    }

    /// Whether no usable `ACPI0013` devices were found in the namespace.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Evaluates `_EVT(gsiv)` for the GED device that owns `gsiv`.
    pub fn run<H: Handler>(&self, gsiv: u32, interpreter: &Interpreter<H>) -> Result<(), GedError> {
        let event = self
            .events
            .iter()
            .find(|event| event.gsiv == gsiv)
            .ok_or(GedError::UnknownInterrupt { gsiv })?;
        interpreter
            .evaluate(
                event.evt_path.clone(),
                vec![Object::Integer(u64::from(gsiv)).wrap()],
            )
            .map(drop)
            .map_err(|error| GedError::Method {
                gsiv,
                path: event.evt_path.clone(),
                error,
            })
    }
}

fn child_path(device: &AmlName, segment: &str) -> Result<AmlName, GedError> {
    child(device, segment).map_err(|error| GedError::Aml {
        path: device.clone(),
        error,
    })
}

fn device_is_usable<H: Handler>(
    interpreter: &Interpreter<H>,
    device: &AmlName,
) -> Result<bool, GedError> {
    let sta_path = child_path(device, "_STA")?;
    let Some(object) = interpreter
        .evaluate_if_present(sta_path.clone(), Vec::new())
        .map_err(|error| GedError::Aml {
            path: sta_path,
            error,
        })?
    else {
        // ACPI 6.5 §6.3.7: an omitted `_STA` means present, enabled, and functioning.
        return Ok(true);
    };
    let Object::Integer(sta) = *object else {
        return Err(GedError::StaNotInteger {
            path: device.clone(),
            typ: object.typ(),
        });
    };
    Ok((sta & STA_PRESENT) != 0 && (sta & STA_FUNCTIONING) != 0)
}

fn verify_evt_method<H: Handler>(
    interpreter: &Interpreter<H>,
    device: &AmlName,
) -> Result<AmlName, GedError> {
    let evt_path = child_path(device, "_EVT")?;
    match interpreter.namespace.lock().get(evt_path.clone()) {
        Ok(object) if object.typ() == ObjectType::Method => Ok(evt_path),
        Ok(object) => Err(GedError::EvtNotAMethod {
            path: evt_path,
            typ: object.typ(),
        }),
        Err(AmlError::ObjectDoesNotExist(_) | AmlError::LevelDoesNotExist(_)) => {
            Err(GedError::MissingEvt {
                device: device.clone(),
            })
        }
        Err(error) => Err(GedError::Aml {
            path: evt_path,
            error,
        }),
    }
}
