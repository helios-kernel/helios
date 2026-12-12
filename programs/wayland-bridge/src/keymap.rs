#![forbid(unsafe_code)]

//! XKB v1 US-QWERTY keymap payload and modifier mask definitions.
//!
//! Wayland clients (`libxkbcommon`, Chromium Ozone/Wayland, GTK, Qt) expect a
//! NUL-terminated XKB v1 keymap transferred via a read-only `SharedBuffer`
//! (`memfd` + `SCM_RIGHTS` on the Linux side) in `wl_keyboard.keymap`.

/// Built-in US-QWERTY XKB v1 keymap matching Linux evdev keycodes (+8 XKB offset).
pub const US_QWERTY_XKB: &str = include_str!("us_qwerty.xkb");

/// XKB modifier bits matching the `modifier_map` declarations in `us_qwerty.xkb`.
pub const MOD_SHIFT: u32 = 1 << 0;
pub const MOD_LOCK: u32 = 1 << 1;
pub const MOD_CTRL: u32 = 1 << 2;
pub const MOD_ALT: u32 = 1 << 3;
pub const MOD_NUM: u32 = 1 << 4;
pub const MOD_LOGO: u32 = 1 << 6;

/// Returns the NUL-terminated keymap bytes ready to write into a `SharedBuffer`.
#[must_use]
pub fn xkb_keymap_bytes() -> Vec<u8> {
    let mut bytes = Vec::with_capacity(US_QWERTY_XKB.len() + 1);
    bytes.extend_from_slice(US_QWERTY_XKB.as_bytes());
    bytes.push(0);
    bytes
}
