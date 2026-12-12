#![forbid(unsafe_code)]

//! Wayland core (1.22+) and `xdg-shell` protocol opcodes, constants, and globals.

/// Global registry entry advertised via `wl_registry.global`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalSpec {
    pub name: u32,
    pub interface: &'static str,
    pub version: u32,
}

pub const GLOBAL_WL_COMPOSITOR: u32 = 1;
pub const GLOBAL_WL_SUBCOMPOSITOR: u32 = 2;
pub const GLOBAL_WL_SHM: u32 = 3;
pub const GLOBAL_XDG_WM_BASE: u32 = 4;
pub const GLOBAL_WL_SEAT: u32 = 5;
pub const GLOBAL_WL_OUTPUT: u32 = 6;
pub const GLOBAL_WL_DATA_DEVICE_MANAGER: u32 = 7;

/// All globals advertised to every Wayland client on `wl_display.get_registry`.
pub const ADVERTISED_GLOBALS: &[GlobalSpec] = &[
    GlobalSpec {
        name: GLOBAL_WL_COMPOSITOR,
        interface: "wl_compositor",
        version: 5,
    },
    GlobalSpec {
        name: GLOBAL_WL_SUBCOMPOSITOR,
        interface: "wl_subcompositor",
        version: 1,
    },
    GlobalSpec {
        name: GLOBAL_WL_SHM,
        interface: "wl_shm",
        version: 1,
    },
    GlobalSpec {
        name: GLOBAL_XDG_WM_BASE,
        interface: "xdg_wm_base",
        version: 5,
    },
    GlobalSpec {
        name: GLOBAL_WL_SEAT,
        interface: "wl_seat",
        version: 7,
    },
    GlobalSpec {
        name: GLOBAL_WL_OUTPUT,
        interface: "wl_output",
        version: 4,
    },
    GlobalSpec {
        name: GLOBAL_WL_DATA_DEVICE_MANAGER,
        interface: "wl_data_device_manager",
        version: 3,
    },
];

/// Highest client-allocated object ID (`0xfeffffff`); IDs `>= 0xff000000` are server-allocated.
pub const MAX_CLIENT_OBJECT_ID: u32 = 0xfeff_ffff;
pub const FIRST_SERVER_OBJECT_ID: u32 = 0xff00_0000;

pub mod wl_display {
    pub const OBJECT_ID: u32 = 1;

    pub const REQ_SYNC: u16 = 0;
    pub const REQ_GET_REGISTRY: u16 = 1;

    pub const EVT_ERROR: u16 = 0;
    pub const EVT_DELETE_ID: u16 = 1;

    pub const ERROR_INVALID_OBJECT: u32 = 0;
    pub const ERROR_INVALID_METHOD: u32 = 1;
    pub const ERROR_NO_MEMORY: u32 = 2;
    pub const ERROR_IMPLEMENTATION: u32 = 3;
}

pub mod wl_registry {
    pub const REQ_BIND: u16 = 0;

    pub const EVT_GLOBAL: u16 = 0;
    pub const EVT_GLOBAL_REMOVE: u16 = 1;
}

pub mod wl_callback {
    pub const EVT_DONE: u16 = 0;
}

pub mod wl_compositor {
    pub const REQ_CREATE_SURFACE: u16 = 0;
    pub const REQ_CREATE_REGION: u16 = 1;
}

pub mod wl_subcompositor {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_GET_SUBSURFACE: u16 = 1;

    pub const ERROR_BAD_SURFACE: u32 = 0;
}

pub mod wl_subsurface {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_SET_POSITION: u16 = 1;
    pub const REQ_PLACE_ABOVE: u16 = 2;
    pub const REQ_PLACE_BELOW: u16 = 3;
    pub const REQ_SET_SYNC: u16 = 4;
    pub const REQ_SET_DESYNC: u16 = 5;

    pub const ERROR_BAD_SURFACE: u32 = 0;
}

pub mod wl_surface {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_ATTACH: u16 = 1;
    pub const REQ_DAMAGE: u16 = 2;
    pub const REQ_FRAME: u16 = 3;
    pub const REQ_SET_OPAQUE_REGION: u16 = 4;
    pub const REQ_SET_INPUT_REGION: u16 = 5;
    pub const REQ_COMMIT: u16 = 6;
    pub const REQ_SET_BUFFER_TRANSFORM: u16 = 7;
    pub const REQ_SET_BUFFER_SCALE: u16 = 8;
    pub const REQ_DAMAGE_BUFFER: u16 = 9;
    pub const REQ_OFFSET: u16 = 10;

    pub const EVT_ENTER: u16 = 0;
    pub const EVT_LEAVE: u16 = 1;

    pub const ERROR_INVALID_SCALE: u32 = 0;
    pub const ERROR_INVALID_TRANSFORM: u32 = 1;
    pub const ERROR_INVALID_SIZE: u32 = 2;
    pub const ERROR_INVALID_OFFSET: u32 = 3;
}

pub mod wl_region {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_ADD: u16 = 1;
    pub const REQ_SUBTRACT: u16 = 2;
}

pub mod wl_shm {
    pub const REQ_CREATE_POOL: u16 = 0;

    pub const EVT_FORMAT: u16 = 0;

    pub const FORMAT_ARGB8888: u32 = 0;
    pub const FORMAT_XRGB8888: u32 = 1;

    pub const ERROR_INVALID_FORMAT: u32 = 0;
    pub const ERROR_INVALID_STRIDE: u32 = 1;
    pub const ERROR_INVALID_FD: u32 = 2;
}

pub mod wl_shm_pool {
    pub const REQ_CREATE_BUFFER: u16 = 0;
    pub const REQ_DESTROY: u16 = 1;
    pub const REQ_RESIZE: u16 = 2;
}

pub mod wl_buffer {
    pub const REQ_DESTROY: u16 = 0;

    pub const EVT_RELEASE: u16 = 0;
}

pub mod xdg_wm_base {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_CREATE_POSITIONER: u16 = 1;
    pub const REQ_GET_XDG_SURFACE: u16 = 2;
    pub const REQ_PONG: u16 = 3;

    pub const EVT_PING: u16 = 0;

    pub const ERROR_ROLE: u32 = 0;
    pub const ERROR_DEFUNCT_SURFACES: u32 = 1;
    pub const ERROR_NOT_THE_TOPMOST_POPUP: u32 = 2;
    pub const ERROR_INVALID_POPUP_PARENT: u32 = 3;
    pub const ERROR_INVALID_SURFACE_STATE: u32 = 4;
    pub const ERROR_INVALID_POSITIONER: u32 = 5;
}

pub mod xdg_positioner {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_SET_SIZE: u16 = 1;
    pub const REQ_SET_ANCHOR_RECT: u16 = 2;
    pub const REQ_SET_ANCHOR: u16 = 3;
    pub const REQ_SET_GRAVITY: u16 = 4;
    pub const REQ_SET_CONSTRAINT_ADJUSTMENT: u16 = 5;
    pub const REQ_SET_OFFSET: u16 = 6;
    pub const REQ_SET_REACTIVE: u16 = 7;
    pub const REQ_SET_PARENT_SIZE: u16 = 8;
    pub const REQ_SET_PARENT_CONFIGURE: u16 = 9;

    pub const ERROR_INVALID_INPUT: u32 = 0;
}

pub mod xdg_surface {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_GET_TOPLEVEL: u16 = 1;
    pub const REQ_GET_POPUP: u16 = 2;
    pub const REQ_SET_WINDOW_GEOMETRY: u16 = 3;
    pub const REQ_ACK_CONFIGURE: u16 = 4;

    pub const EVT_CONFIGURE: u16 = 0;

    pub const ERROR_NOT_CONSTRUCTED: u32 = 1;
    pub const ERROR_ALREADY_CONSTRUCTED: u32 = 2;
    pub const ERROR_UNCONFIGURED_BUFFER: u32 = 3;
    pub const ERROR_INVALID_SERIAL: u32 = 4;
    pub const ERROR_INVALID_SIZE: u32 = 5;
}

pub mod xdg_toplevel {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_SET_PARENT: u16 = 1;
    pub const REQ_SET_TITLE: u16 = 2;
    pub const REQ_SET_APP_ID: u16 = 3;
    pub const REQ_SHOW_WINDOW_MENU: u16 = 4;
    pub const REQ_MOVE: u16 = 5;
    pub const REQ_RESIZE: u16 = 6;
    pub const REQ_SET_MAX_SIZE: u16 = 7;
    pub const REQ_SET_MIN_SIZE: u16 = 8;
    pub const REQ_SET_MAXIMIZED: u16 = 9;
    pub const REQ_UNSET_MAXIMIZED: u16 = 10;
    pub const REQ_SET_FULLSCREEN: u16 = 11;
    pub const REQ_UNSET_FULLSCREEN: u16 = 12;
    pub const REQ_SET_MINIMIZED: u16 = 13;

    pub const EVT_CONFIGURE: u16 = 0;
    pub const EVT_CLOSE: u16 = 1;
    pub const EVT_CONFIGURE_BOUNDS: u16 = 2;
    pub const EVT_WM_CAPABILITIES: u16 = 3;

    pub const STATE_MAXIMIZED: u32 = 1;
    pub const STATE_FULLSCREEN: u32 = 2;
    pub const STATE_RESIZING: u32 = 3;
    pub const STATE_ACTIVATED: u32 = 4;
}

pub mod xdg_popup {
    pub const REQ_DESTROY: u16 = 0;
    pub const REQ_GRAB: u16 = 1;
    pub const REQ_REPOSITION: u16 = 2;

    pub const EVT_CONFIGURE: u16 = 0;
    pub const EVT_POPUP_DONE: u16 = 1;
    pub const EVT_REPOSITIONED: u16 = 2;
}

pub mod wl_seat {
    pub const REQ_GET_POINTER: u16 = 0;
    pub const REQ_GET_KEYBOARD: u16 = 1;
    pub const REQ_GET_TOUCH: u16 = 2;
    pub const REQ_RELEASE: u16 = 3;

    pub const EVT_CAPABILITIES: u16 = 0;
    pub const EVT_NAME: u16 = 1;

    pub const CAPABILITY_POINTER: u32 = 1;
    pub const CAPABILITY_KEYBOARD: u32 = 2;
    pub const CAPABILITY_TOUCH: u32 = 4;
}

pub mod wl_keyboard {
    pub const REQ_RELEASE: u16 = 0;

    pub const EVT_KEYMAP: u16 = 0;
    pub const EVT_ENTER: u16 = 1;
    pub const EVT_LEAVE: u16 = 2;
    pub const EVT_KEY: u16 = 3;
    pub const EVT_MODIFIERS: u16 = 4;
    pub const EVT_REPEAT_INFO: u16 = 5;

    pub const KEYMAP_FORMAT_NO_KEYMAP: u32 = 0;
    pub const KEYMAP_FORMAT_XKB_V1: u32 = 1;

    pub const KEY_STATE_RELEASED: u32 = 0;
    pub const KEY_STATE_PRESSED: u32 = 1;
}

pub mod wl_pointer {
    pub const REQ_SET_CURSOR: u16 = 0;
    pub const REQ_RELEASE: u16 = 1;

    pub const EVT_ENTER: u16 = 0;
    pub const EVT_LEAVE: u16 = 1;
    pub const EVT_MOTION: u16 = 2;
    pub const EVT_BUTTON: u16 = 3;
    pub const EVT_AXIS: u16 = 4;
    pub const EVT_FRAME: u16 = 5;
    pub const EVT_AXIS_SOURCE: u16 = 6;
    pub const EVT_AXIS_STOP: u16 = 7;
    pub const EVT_AXIS_DISCRETE: u16 = 8;

    pub const BUTTON_STATE_RELEASED: u32 = 0;
    pub const BUTTON_STATE_PRESSED: u32 = 1;

    pub const AXIS_VERTICAL_SCROLL: u32 = 0;
    pub const AXIS_HORIZONTAL_SCROLL: u32 = 1;

    pub const AXIS_SOURCE_WHEEL: u32 = 0;
}

pub mod wl_touch {
    pub const REQ_RELEASE: u16 = 0;
}

pub mod wl_output {
    pub const REQ_RELEASE: u16 = 0;

    pub const EVT_GEOMETRY: u16 = 0;
    pub const EVT_MODE: u16 = 1;
    pub const EVT_DONE: u16 = 2;
    pub const EVT_SCALE: u16 = 3;
    pub const EVT_NAME: u16 = 4;
    pub const EVT_DESCRIPTION: u16 = 5;

    pub const SUBPIXEL_UNKNOWN: i32 = 0;
    pub const TRANSFORM_NORMAL: i32 = 0;
    pub const MODE_CURRENT: u32 = 0x1;
    pub const MODE_PREFERRED: u32 = 0x2;
}

pub mod wl_data_device_manager {
    pub const REQ_CREATE_DATA_SOURCE: u16 = 0;
    pub const REQ_GET_DATA_DEVICE: u16 = 1;
}

pub mod wl_data_source {
    pub const REQ_OFFER: u16 = 0;
    pub const REQ_DESTROY: u16 = 1;
    pub const REQ_SET_ACTIONS: u16 = 2;

    pub const EVT_TARGET: u16 = 0;
    pub const EVT_SEND: u16 = 1;
    pub const EVT_CANCELLED: u16 = 2;
    pub const EVT_DND_DROP_PERFORMED: u16 = 3;
    pub const EVT_DND_FINISHED: u16 = 4;
    pub const EVT_ACTION: u16 = 5;
}

pub mod wl_data_device {
    pub const REQ_START_DRAG: u16 = 0;
    pub const REQ_SET_SELECTION: u16 = 1;
    pub const REQ_RELEASE: u16 = 2;

    pub const EVT_DATA_OFFER: u16 = 0;
    pub const EVT_ENTER: u16 = 1;
    pub const EVT_LEAVE: u16 = 2;
    pub const EVT_MOTION: u16 = 3;
    pub const EVT_DROP: u16 = 4;
    pub const EVT_SELECTION: u16 = 5;
}

pub mod wl_data_offer {
    pub const REQ_ACCEPT: u16 = 0;
    pub const REQ_RECEIVE: u16 = 1;
    pub const REQ_DESTROY: u16 = 2;
    pub const REQ_FINISH: u16 = 3;
    pub const REQ_SET_ACTIONS: u16 = 4;

    pub const EVT_OFFER: u16 = 0;
    pub const EVT_SOURCE_ACTIONS: u16 = 1;
    pub const EVT_ACTION: u16 = 2;
}
