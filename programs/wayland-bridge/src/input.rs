#![forbid(unsafe_code)]

//! Evdev (`helios:system/surface` / `helios:system/input`) -> Wayland `wl_seat`
//! (`wl_keyboard` and `wl_pointer`) input translator.
//!
//! `programs/compositor` delivers raw Linux evdev `(kind, code, value)` triples
//! with `ABS_X`/`ABS_Y` already translated into surface-local pixel coordinates
//! and each physical report terminated by `SYN_REPORT`. This module converts
//! those streams into properly ordered Wayland `wl_keyboard` and `wl_pointer`
//! events with tracked modifier masks and `wl_pointer.frame` grouping.

use helios_api::input::codes;
use helios_api::surface::InputEvent;

use crate::keymap::{MOD_ALT, MOD_CTRL, MOD_LOCK, MOD_LOGO, MOD_NUM, MOD_SHIFT};
use crate::protocol::wl_pointer;
use crate::wire::WaylandFixed;

/// Standard Wayland scroll axis step per evdev wheel detent (15.0 surface px).
const WHEEL_AXIS_STEP_FIXED: i32 = 15 * 256;

/// Platform-independent evdev input triple.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvdevEvent {
    pub kind: u16,
    pub code: u16,
    pub value: i32,
}

impl From<InputEvent> for EvdevEvent {
    fn from(event: InputEvent) -> Self {
        Self {
            kind: event.kind,
            code: event.code,
            value: event.value,
        }
    }
}

/// High-level Wayland seat events produced from evdev input frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeatEvent {
    KeyboardEnter {
        surface_id: u32,
        keys: Vec<u32>,
    },
    KeyboardLeave {
        surface_id: u32,
    },
    Key {
        time_ms: u32,
        key: u32,
        pressed: bool,
    },
    Modifiers {
        depressed: u32,
        latched: u32,
        locked: u32,
        group: u32,
    },
    PointerEnter {
        surface_id: u32,
        x: WaylandFixed,
        y: WaylandFixed,
    },
    PointerLeave {
        surface_id: u32,
    },
    PointerMotion {
        time_ms: u32,
        x: WaylandFixed,
        y: WaylandFixed,
    },
    PointerButton {
        time_ms: u32,
        button: u32,
        pressed: bool,
    },
    PointerAxis {
        time_ms: u32,
        axis: u32,
        value: WaylandFixed,
        discrete: i32,
    },
    PointerFrame,
}

/// Stateful per-client translator from Helios surface evdev streams to Wayland
/// `wl_keyboard` and `wl_pointer` events.
#[derive(Debug, Default)]
pub struct SeatInputTranslator {
    keyboard_focus: Option<u32>,
    pointer_focus: Option<u32>,
    pointer_x: i32,
    pointer_y: i32,
    pressed_keys: Vec<u32>,
    mods_depressed: u32,
    mods_latched: u32,
    mods_locked: u32,
    mods_group: u32,
    pending_abs_x: Option<i32>,
    pending_abs_y: Option<i32>,
    pending_rel_x: i32,
    pending_rel_y: i32,
    pending_wheel_v: i32,
    pending_wheel_h: i32,
    pending_buttons: Vec<(u32, bool)>,
    pending_keys: Vec<(u32, bool)>,
}

impl SeatInputTranslator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub const fn keyboard_focus(&self) -> Option<u32> {
        self.keyboard_focus
    }

    #[must_use]
    pub const fn pointer_focus(&self) -> Option<u32> {
        self.pointer_focus
    }

    /// Emits leave events if `surface_id` currently holds keyboard or pointer focus.
    pub fn notify_surface_destroyed(&mut self, surface_id: u32) -> Vec<SeatEvent> {
        let mut out = Vec::new();
        if self.keyboard_focus == Some(surface_id) {
            self.keyboard_focus = None;
            self.pressed_keys.clear();
            out.push(SeatEvent::KeyboardLeave { surface_id });
        }
        if self.pointer_focus == Some(surface_id) {
            self.pointer_focus = None;
            out.push(SeatEvent::PointerLeave { surface_id });
            out.push(SeatEvent::PointerFrame);
        }
        out
    }

    /// Feeds a batch of evdev events belonging to `surface_id` (with dimensions
    /// `(surface_width, surface_height)`) and returns the resulting Wayland
    /// seat events.
    pub fn process_events(
        &mut self,
        surface_id: u32,
        surface_width: u32,
        surface_height: u32,
        time_ms: u32,
        events: &[EvdevEvent],
    ) -> Vec<SeatEvent> {
        let mut out = Vec::new();
        for &ev in events {
            match ev.kind {
                codes::EV_SYN if ev.code == codes::SYN_REPORT => {
                    self.flush_frame(surface_id, surface_width, surface_height, time_ms, &mut out);
                }
                codes::EV_ABS => match ev.code {
                    codes::ABS_X => self.pending_abs_x = Some(ev.value),
                    codes::ABS_Y => self.pending_abs_y = Some(ev.value),
                    _ => {}
                },
                codes::EV_REL => match ev.code {
                    codes::REL_X => {
                        self.pending_rel_x = self.pending_rel_x.saturating_add(ev.value)
                    }
                    codes::REL_Y => {
                        self.pending_rel_y = self.pending_rel_y.saturating_add(ev.value)
                    }
                    codes::REL_WHEEL => {
                        self.pending_wheel_v = self.pending_wheel_v.saturating_add(ev.value);
                    }
                    codes::REL_HWHEEL => {
                        self.pending_wheel_h = self.pending_wheel_h.saturating_add(ev.value);
                    }
                    _ => {}
                },
                codes::EV_KEY => {
                    // Ignore autorepeat (value == 2); Wayland clients handle key repeat
                    // themselves using `wl_keyboard.repeat_info`.
                    if ev.value == 0 || ev.value == 1 {
                        let pressed = ev.value == 1;
                        if is_pointer_button(ev.code) {
                            self.pending_buttons.push((u32::from(ev.code), pressed));
                        } else {
                            self.pending_keys.push((u32::from(ev.code), pressed));
                        }
                    }
                }
                _ => {}
            }
        }
        out
    }

    fn flush_frame(
        &mut self,
        surface_id: u32,
        surface_width: u32,
        surface_height: u32,
        time_ms: u32,
        out: &mut Vec<SeatEvent>,
    ) {
        let mut pointer_dirty = false;

        // Compute new pointer coordinates if moved.
        let max_x = surface_width.saturating_sub(1) as i32;
        let max_y = surface_height.saturating_sub(1) as i32;
        let mut pointer_moved = false;
        if let Some(ax) = self.pending_abs_x.take() {
            let clamped = ax.clamp(0, max_x);
            if clamped != self.pointer_x {
                self.pointer_x = clamped;
                pointer_moved = true;
            }
        }
        if let Some(ay) = self.pending_abs_y.take() {
            let clamped = ay.clamp(0, max_y);
            if clamped != self.pointer_y {
                self.pointer_y = clamped;
                pointer_moved = true;
            }
        }
        if self.pending_rel_x != 0 || self.pending_rel_y != 0 {
            let nx = self
                .pointer_x
                .saturating_add(self.pending_rel_x)
                .clamp(0, max_x);
            let ny = self
                .pointer_y
                .saturating_add(self.pending_rel_y)
                .clamp(0, max_y);
            self.pending_rel_x = 0;
            self.pending_rel_y = 0;
            if nx != self.pointer_x || ny != self.pointer_y {
                self.pointer_x = nx;
                self.pointer_y = ny;
                pointer_moved = true;
            }
        }

        let has_pointer_activity = pointer_moved
            || !self.pending_buttons.is_empty()
            || self.pending_wheel_v != 0
            || self.pending_wheel_h != 0;

        if has_pointer_activity && self.pointer_focus != Some(surface_id) {
            if let Some(prev) = self.pointer_focus.take() {
                out.push(SeatEvent::PointerLeave { surface_id: prev });
            }
            self.pointer_focus = Some(surface_id);
            out.push(SeatEvent::PointerEnter {
                surface_id,
                x: WaylandFixed::from_int(self.pointer_x),
                y: WaylandFixed::from_int(self.pointer_y),
            });
            pointer_dirty = true;
            // Enter already carries the current pointer position.
            pointer_moved = false;
        }

        if pointer_moved {
            out.push(SeatEvent::PointerMotion {
                time_ms,
                x: WaylandFixed::from_int(self.pointer_x),
                y: WaylandFixed::from_int(self.pointer_y),
            });
            pointer_dirty = true;
        }

        for (button, pressed) in self.pending_buttons.drain(..) {
            out.push(SeatEvent::PointerButton {
                time_ms,
                button,
                pressed,
            });
            pointer_dirty = true;
        }

        if self.pending_wheel_v != 0 {
            let detents = core::mem::take(&mut self.pending_wheel_v);
            // Evdev positive REL_WHEEL is scroll-up; Wayland positive vertical axis is scroll-down.
            let discrete = -detents;
            out.push(SeatEvent::PointerAxis {
                time_ms,
                axis: wl_pointer::AXIS_VERTICAL_SCROLL,
                value: WaylandFixed::from_raw(discrete.saturating_mul(WHEEL_AXIS_STEP_FIXED)),
                discrete,
            });
            pointer_dirty = true;
        }

        if self.pending_wheel_h != 0 {
            let detents = core::mem::take(&mut self.pending_wheel_h);
            out.push(SeatEvent::PointerAxis {
                time_ms,
                axis: wl_pointer::AXIS_HORIZONTAL_SCROLL,
                value: WaylandFixed::from_raw(detents.saturating_mul(WHEEL_AXIS_STEP_FIXED)),
                discrete: detents,
            });
            pointer_dirty = true;
        }

        if pointer_dirty {
            out.push(SeatEvent::PointerFrame);
        }

        // Keyboard focus & keys.
        if !self.pending_keys.is_empty() {
            if self.keyboard_focus != Some(surface_id) {
                if let Some(prev) = self.keyboard_focus.take() {
                    out.push(SeatEvent::KeyboardLeave { surface_id: prev });
                }
                self.keyboard_focus = Some(surface_id);
                out.push(SeatEvent::KeyboardEnter {
                    surface_id,
                    keys: self.pressed_keys.clone(),
                });
                out.push(SeatEvent::Modifiers {
                    depressed: self.mods_depressed,
                    latched: self.mods_latched,
                    locked: self.mods_locked,
                    group: self.mods_group,
                });
            }

            let keys = core::mem::take(&mut self.pending_keys);
            for (key, pressed) in keys {
                if pressed {
                    if !self.pressed_keys.contains(&key) {
                        self.pressed_keys.push(key);
                    }
                } else {
                    self.pressed_keys.retain(|&k| k != key);
                }

                out.push(SeatEvent::Key {
                    time_ms,
                    key,
                    pressed,
                });

                if self.update_modifiers(key, pressed) {
                    out.push(SeatEvent::Modifiers {
                        depressed: self.mods_depressed,
                        latched: self.mods_latched,
                        locked: self.mods_locked,
                        group: self.mods_group,
                    });
                }
            }
        }
    }

    /// Updates depressed/locked XKB modifier masks; returns `true` if any mask changed.
    fn update_modifiers(&mut self, key: u32, pressed: bool) -> bool {
        let prev_depressed = self.mods_depressed;
        let prev_locked = self.mods_locked;

        let code = key as u16;
        match code {
            codes::KEY_LEFTSHIFT | codes::KEY_RIGHTSHIFT => {
                let held = self.pressed_keys.contains(&u32::from(codes::KEY_LEFTSHIFT))
                    || self
                        .pressed_keys
                        .contains(&u32::from(codes::KEY_RIGHTSHIFT));
                set_mask(&mut self.mods_depressed, MOD_SHIFT, held);
            }
            codes::KEY_LEFTCTRL | codes::KEY_RIGHTCTRL => {
                let held = self.pressed_keys.contains(&u32::from(codes::KEY_LEFTCTRL))
                    || self.pressed_keys.contains(&u32::from(codes::KEY_RIGHTCTRL));
                set_mask(&mut self.mods_depressed, MOD_CTRL, held);
            }
            codes::KEY_LEFTALT | codes::KEY_RIGHTALT => {
                let held = self.pressed_keys.contains(&u32::from(codes::KEY_LEFTALT))
                    || self.pressed_keys.contains(&u32::from(codes::KEY_RIGHTALT));
                set_mask(&mut self.mods_depressed, MOD_ALT, held);
            }
            codes::KEY_LEFTMETA | codes::KEY_RIGHTMETA => {
                let held = self.pressed_keys.contains(&u32::from(codes::KEY_LEFTMETA))
                    || self.pressed_keys.contains(&u32::from(codes::KEY_RIGHTMETA));
                set_mask(&mut self.mods_depressed, MOD_LOGO, held);
            }
            codes::KEY_CAPSLOCK if pressed => {
                self.mods_locked ^= MOD_LOCK;
            }
            codes::KEY_NUMLOCK if pressed => {
                self.mods_locked ^= MOD_NUM;
            }
            _ => {}
        }

        self.mods_depressed != prev_depressed || self.mods_locked != prev_locked
    }
}

const fn set_mask(word: &mut u32, bit: u32, enabled: bool) {
    if enabled {
        *word |= bit;
    } else {
        *word &= !bit;
    }
}

/// Returns `true` if the Linux evdev `EV_KEY` code is a mouse/pointer button (`BTN_MOUSE..=BTN_TASK`).
#[must_use]
pub const fn is_pointer_button(code: u16) -> bool {
    code >= codes::BTN_LEFT && code <= codes::BTN_TASK
}
