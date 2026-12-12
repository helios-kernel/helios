#![forbid(unsafe_code)]

//! Wayland `wl_shm` pools, bounds-checked buffer specs, damage geometry, and
//! `ARGB8888`/`XRGB8888` -> Helios `bgrx8888` pixel conversion.
//!
//! Designed with an explicit [`BufferBacking`] enum so future M3-2 (`#1485`)
//! `zwp_linux_dmabuf_v1` + `wp_linux_drm_syncobj_v1` buffers plug straight into
//! `wl_buffer` and `wl_surface.commit` without reshaping the SHM path.

use std::sync::Arc;

use helios_api::surface::BYTES_PER_PIXEL;

use crate::error::ProtocolError;
use crate::protocol::wl_shm;

/// Maximum pixel dimension along either axis accepted for a single Wayland buffer.
pub const MAX_SURFACE_DIM: u32 = 8192;

/// Maximum row stride in bytes accepted for a single SHM buffer (8192 * 4 * 2).
pub const MAX_SHM_STRIDE: usize = (MAX_SURFACE_DIM as usize) * BYTES_PER_PIXEL * 2;

/// Supported Wayland SHM pixel formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShmFormat {
    /// Little-endian premultiplied `[B, G, R, A]`.
    Argb8888,
    /// Little-endian opaque `[B, G, R, X]`.
    Xrgb8888,
}

impl ShmFormat {
    pub fn from_wire(raw: u32, object_id: u32) -> Result<Self, ProtocolError> {
        match raw {
            wl_shm::FORMAT_ARGB8888 => Ok(Self::Argb8888),
            wl_shm::FORMAT_XRGB8888 => Ok(Self::Xrgb8888),
            other => Err(ProtocolError::new(
                object_id,
                wl_shm::ERROR_INVALID_FORMAT,
                format!("unsupported wl_shm format {other:#x}"),
            )),
        }
    }
}

/// Validated SHM buffer geometry inside a `wl_shm_pool`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmBufferSpec {
    pub offset: usize,
    pub width: u32,
    pub height: u32,
    pub stride: usize,
    pub format: ShmFormat,
}

impl ShmBufferSpec {
    /// Validates `offset`, `width`, `height`, `stride`, and `format` against
    /// `pool_size` using checked arithmetic so overflow or out-of-bounds
    /// requests always yield a Wayland protocol error instead of panicking.
    pub fn validate(
        object_id: u32,
        pool_size: usize,
        offset: i32,
        width: i32,
        height: i32,
        stride: i32,
        format: u32,
    ) -> Result<Self, ProtocolError> {
        let format = ShmFormat::from_wire(format, object_id)?;
        if width <= 0 || height <= 0 {
            return Err(ProtocolError::new(
                object_id,
                wl_shm::ERROR_INVALID_STRIDE,
                format!("non-positive buffer dimensions {width}x{height}"),
            ));
        }
        let width_u32 = width as u32;
        let height_u32 = height as u32;
        if width_u32 > MAX_SURFACE_DIM || height_u32 > MAX_SURFACE_DIM {
            return Err(ProtocolError::new(
                object_id,
                wl_shm::ERROR_INVALID_STRIDE,
                format!(
                    "buffer dimensions {width_u32}x{height_u32} exceed maximum {MAX_SURFACE_DIM}"
                ),
            ));
        }
        if offset < 0 || stride <= 0 {
            return Err(ProtocolError::new(
                object_id,
                wl_shm::ERROR_INVALID_STRIDE,
                format!("invalid negative offset ({offset}) or non-positive stride ({stride})"),
            ));
        }
        let offset = offset as usize;
        let stride = stride as usize;
        let row_bytes = (width_u32 as usize)
            .checked_mul(BYTES_PER_PIXEL)
            .ok_or_else(|| {
                ProtocolError::new(
                    object_id,
                    wl_shm::ERROR_INVALID_STRIDE,
                    "buffer row byte size overflow",
                )
            })?;
        if stride < row_bytes || stride > MAX_SHM_STRIDE {
            return Err(ProtocolError::new(
                object_id,
                wl_shm::ERROR_INVALID_STRIDE,
                format!("stride {stride} invalid for row width {row_bytes}"),
            ));
        }
        let preceding_rows = (height_u32 as usize - 1)
            .checked_mul(stride)
            .ok_or_else(|| {
                ProtocolError::new(
                    object_id,
                    wl_shm::ERROR_INVALID_STRIDE,
                    "buffer byte extent overflow",
                )
            })?;
        let required_bytes = preceding_rows.checked_add(row_bytes).ok_or_else(|| {
            ProtocolError::new(
                object_id,
                wl_shm::ERROR_INVALID_STRIDE,
                "buffer byte extent overflow",
            )
        })?;
        let end = offset.checked_add(required_bytes).ok_or_else(|| {
            ProtocolError::new(
                object_id,
                wl_shm::ERROR_INVALID_STRIDE,
                "buffer offset + extent overflow",
            )
        })?;
        if end > pool_size {
            return Err(ProtocolError::new(
                object_id,
                wl_shm::ERROR_INVALID_STRIDE,
                format!("buffer range {offset}..{end} exceeds pool size {pool_size}"),
            ));
        }
        Ok(Self {
            offset,
            width: width_u32,
            height: height_u32,
            stride,
            format,
        })
    }

    /// Total contiguous byte span from `offset` through the last pixel of the last row.
    #[must_use]
    pub const fn byte_span(&self) -> usize {
        (self.height as usize - 1) * self.stride + (self.width as usize) * BYTES_PER_PIXEL
    }
}

/// Shared memory pool backing one or more `wl_buffer` objects.
///
/// Per the Wayland specification, destroying a `wl_shm_pool` object removes
/// its object ID from the wire protocol while existing `wl_buffer`s retain
/// access to the pool's backing memory until those buffers are destroyed.
#[derive(Debug)]
pub struct ShmPool<B> {
    pub buffer: B,
    pub size: usize,
}

/// CPU shared-memory buffer backing a `wl_buffer`.
#[derive(Debug, Clone)]
pub struct ShmBuffer<B> {
    pub pool: Arc<ShmPool<B>>,
    pub spec: ShmBufferSpec,
}

/// Backing storage behind a `wl_buffer`.
///
/// Structured as an enum so M3-2 (`#1485` `zwp_linux_dmabuf_v1` and
/// `wp_linux_drm_syncobj_v1`) can add a GPU-backed variant alongside `Shm`
/// without altering `wl_buffer` or `wl_surface` ownership.
#[derive(Debug, Clone)]
pub enum BufferBacking<B> {
    Shm(ShmBuffer<B>),
}

impl<B> BufferBacking<B> {
    #[must_use]
    pub const fn dimensions(&self) -> (u32, u32) {
        match self {
            Self::Shm(shm) => (shm.spec.width, shm.spec.height),
        }
    }
}

/// Signed Wayland rectangle (`wl_surface.damage`, `wl_region`, `xdg_surface` geometry).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RectI32 {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

/// Unsigned surface-local damage rectangle passed to `helios:system/surface.commit`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DamageRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl DamageRect {
    #[must_use]
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    #[must_use]
    pub const fn full(width: u32, height: u32) -> Self {
        Self {
            x: 0,
            y: 0,
            width,
            height,
        }
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.width == 0 || self.height == 0
    }

    /// Clamps a signed Wayland damage rectangle to `[0..bounds_w, 0..bounds_h]`.
    #[must_use]
    pub fn clamp_signed(rect: RectI32, bounds_w: u32, bounds_h: u32) -> Option<Self> {
        if rect.width <= 0 || rect.height <= 0 || bounds_w == 0 || bounds_h == 0 {
            return None;
        }
        let x0 = i64::from(rect.x).max(0);
        let y0 = i64::from(rect.y).max(0);
        let x1 = (i64::from(rect.x) + i64::from(rect.width)).min(i64::from(bounds_w));
        let y1 = (i64::from(rect.y) + i64::from(rect.height)).min(i64::from(bounds_h));
        if x1 <= x0 || y1 <= y0 {
            return None;
        }
        Some(Self {
            x: x0 as u32,
            y: y0 as u32,
            width: (x1 - x0) as u32,
            height: (y1 - y0) as u32,
        })
    }

    /// Returns the smallest bounding rectangle covering both `self` and `other`.
    #[must_use]
    pub fn union(self, other: Self) -> Self {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return self;
        }
        let x0 = self.x.min(other.x);
        let y0 = self.y.min(other.y);
        let x1 = self
            .x
            .saturating_add(self.width)
            .max(other.x.saturating_add(other.width));
        let y1 = self
            .y
            .saturating_add(self.height)
            .max(other.y.saturating_add(other.height));
        Self {
            x: x0,
            y: y0,
            width: x1.saturating_sub(x0),
            height: y1.saturating_sub(y0),
        }
    }
}

/// Destination Helios `bgrx8888` pixel buffer for [`blit_shm_to_bgrx8888`].
pub struct BlitTarget<'a> {
    pub pixels: &'a mut [u8],
    pub width: u32,
    pub height: u32,
}

/// Placement, damage clip, and blending options for [`blit_shm_to_bgrx8888`].
#[derive(Debug, Clone, Copy)]
pub struct BlitOptions {
    pub dst_x: i32,
    pub dst_y: i32,
    pub clip: DamageRect,
    pub blend_alpha: bool,
}

/// Copies and converts SHM pixels (`ARGB8888` or `XRGB8888`) into a Helios
/// `bgrx8888` surface buffer at signed destination offset `(opts.dst_x, opts.dst_y)`,
/// clipped to `opts.clip`.
///
/// `src_bytes` must start at `spec.offset` and contain at least `spec.byte_span()`
/// bytes. When `opts.blend_alpha` is `true` and `spec.format == ShmFormat::Argb8888`,
/// performs premultiplied Porter-Duff `SRC_OVER` compositing (used for
/// `wl_subsurface` compositing onto a parent surface).
pub fn blit_shm_to_bgrx8888(
    src_bytes: &[u8],
    spec: &ShmBufferSpec,
    target: &mut BlitTarget<'_>,
    opts: BlitOptions,
) {
    let dst_width = target.width;
    let dst_height = target.height;
    let dst = &mut *target.pixels;
    if opts.clip.is_empty() || dst_width == 0 || dst_height == 0 {
        return;
    }
    if src_bytes.len() < spec.byte_span() {
        return;
    }
    let dst_stride = (dst_width as usize) * BYTES_PER_PIXEL;
    if dst.len() < dst_stride.saturating_mul(dst_height as usize) {
        return;
    }

    let clip_x0 = i64::from(opts.clip.x);
    let clip_y0 = i64::from(opts.clip.y);
    let clip_x1 = i64::from(opts.clip.x.saturating_add(opts.clip.width).min(dst_width));
    let clip_y1 = i64::from(opts.clip.y.saturating_add(opts.clip.height).min(dst_height));

    let src_dst_x0 = i64::from(opts.dst_x);
    let src_dst_y0 = i64::from(opts.dst_y);
    let src_dst_x1 = src_dst_x0 + i64::from(spec.width);
    let src_dst_y1 = src_dst_y0 + i64::from(spec.height);

    let x0 = clip_x0.max(src_dst_x0);
    let y0 = clip_y0.max(src_dst_y0);
    let x1 = clip_x1.min(src_dst_x1);
    let y1 = clip_y1.min(src_dst_y1);
    if x1 <= x0 || y1 <= y0 {
        return;
    }

    let cols = (x1 - x0) as usize;
    let src_start_col = (x0 - src_dst_x0) as usize;
    let dst_start_col = x0 as usize;

    for y in y0..y1 {
        let src_row_idx = (y - src_dst_y0) as usize;
        let dst_row_idx = y as usize;
        let src_row_off = src_row_idx * spec.stride + src_start_col * BYTES_PER_PIXEL;
        let dst_row_off = dst_row_idx * dst_stride + dst_start_col * BYTES_PER_PIXEL;
        let byte_len = cols * BYTES_PER_PIXEL;

        let src_slice = &src_bytes[src_row_off..src_row_off + byte_len];
        let dst_slice = &mut dst[dst_row_off..dst_row_off + byte_len];
        let (src_pixels, _) = src_slice.as_chunks::<BYTES_PER_PIXEL>();
        let (dst_pixels, _) = dst_slice.as_chunks_mut::<BYTES_PER_PIXEL>();

        match (spec.format, opts.blend_alpha) {
            (ShmFormat::Argb8888, true) => {
                for (s, d) in src_pixels.iter().zip(dst_pixels.iter_mut()) {
                    let alpha = s[3];
                    if alpha == 0xff {
                        d[0] = s[0];
                        d[1] = s[1];
                        d[2] = s[2];
                        d[3] = 0xff;
                    } else if alpha != 0 {
                        let inv = u16::from(255 - alpha);
                        d[0] = s[0].saturating_add(((u16::from(d[0]) * inv + 127) / 255) as u8);
                        d[1] = s[1].saturating_add(((u16::from(d[1]) * inv + 127) / 255) as u8);
                        d[2] = s[2].saturating_add(((u16::from(d[2]) * inv + 127) / 255) as u8);
                        d[3] = 0xff;
                    }
                }
            }
            (ShmFormat::Xrgb8888, _) | (ShmFormat::Argb8888, false) => {
                // Both Wayland XRGB8888/ARGB8888 (LE) and Helios bgrx8888 store
                // channels in [B, G, R, X/A] byte order; set X = 0xFF so every
                // scanout pixel is unambiguously opaque.
                for (s, d) in src_pixels.iter().zip(dst_pixels.iter_mut()) {
                    d[0] = s[0];
                    d[1] = s[1];
                    d[2] = s[2];
                    d[3] = 0xff;
                }
            }
        }
    }
}
