#![forbid(unsafe_code)]

//! `zwp_linux_dmabuf_v1` format/modifier mapping, format-table encoding,
//! plane & bounds validation, and zero-copy GPU buffer backing.

use std::collections::BTreeMap;

use helios_api::image::{ImageLayout, PixelFormat};
use helios_api::surface::BYTES_PER_PIXEL;

use crate::backend::GpuBufferHandle;
use crate::error::ProtocolError;
use crate::protocol::{drm_fourcc, zwp_linux_buffer_params_v1};
use crate::shm::MAX_SURFACE_DIM;

/// Maximum DRM plane index accepted by `zwp_linux_buffer_params_v1.add` (`0..4`).
pub const MAX_DMABUF_PLANES: u32 = 4;

/// Size in bytes of one entry in `zwp_linux_dmabuf_feedback_v1.format_table`
/// (`u32 format + u32 pad + u64 modifier`).
pub const FORMAT_TABLE_ENTRY_BYTES: usize = 16;

/// Supported DRM FourCC formats for linear zero-copy GPU presentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaBufFormat {
    /// `DRM_FORMAT_ARGB8888` (LE `[B, G, R, A]` -> Helios `PixelFormat::Bgra8888`).
    Argb8888,
    /// `DRM_FORMAT_XRGB8888` (LE `[B, G, R, X]` -> Helios `PixelFormat::Bgrx8888`).
    Xrgb8888,
    /// `DRM_FORMAT_ABGR8888` (LE `[R, G, B, A]` -> Helios `PixelFormat::Rgba8888`).
    Abgr8888,
    /// `DRM_FORMAT_XBGR8888` (LE `[R, G, B, X]` -> Helios `PixelFormat::Rgbx8888`).
    Xbgr8888,
}

/// All DRM FourCC formats advertised over `zwp_linux_dmabuf_v1` (with `DRM_FORMAT_MOD_LINEAR`).
pub const SUPPORTED_DMABUF_FORMATS: &[DmaBufFormat] = &[
    DmaBufFormat::Argb8888,
    DmaBufFormat::Xrgb8888,
    DmaBufFormat::Abgr8888,
    DmaBufFormat::Xbgr8888,
];

impl DmaBufFormat {
    /// Returns the DRM FourCC code for this format.
    #[must_use]
    pub const fn fourcc(self) -> u32 {
        match self {
            Self::Argb8888 => drm_fourcc::DRM_FORMAT_ARGB8888,
            Self::Xrgb8888 => drm_fourcc::DRM_FORMAT_XRGB8888,
            Self::Abgr8888 => drm_fourcc::DRM_FORMAT_ABGR8888,
            Self::Xbgr8888 => drm_fourcc::DRM_FORMAT_XBGR8888,
        }
    }

    /// Parses a wire DRM FourCC code or emits `zwp_linux_buffer_params_v1.invalid_format`.
    pub fn from_fourcc(raw: u32, params_id: u32) -> Result<Self, ProtocolError> {
        match raw {
            drm_fourcc::DRM_FORMAT_ARGB8888 => Ok(Self::Argb8888),
            drm_fourcc::DRM_FORMAT_XRGB8888 => Ok(Self::Xrgb8888),
            drm_fourcc::DRM_FORMAT_ABGR8888 => Ok(Self::Abgr8888),
            drm_fourcc::DRM_FORMAT_XBGR8888 => Ok(Self::Xbgr8888),
            other => Err(ProtocolError::new(
                params_id,
                zwp_linux_buffer_params_v1::ERROR_INVALID_FORMAT,
                format!("unsupported DRM FourCC format {other:#010x}"),
            )),
        }
    }

    /// Maps this little-endian DRM FourCC to the exact matching Helios GPU
    /// `PixelFormat` (matching virtio-gpu's memory-order pixel formats).
    #[must_use]
    pub const fn to_pixel_format(self) -> PixelFormat {
        match self {
            Self::Argb8888 => PixelFormat::Bgra8888,
            Self::Xrgb8888 => PixelFormat::Bgrx8888,
            Self::Abgr8888 => PixelFormat::Rgba8888,
            Self::Xbgr8888 => PixelFormat::Rgbx8888,
        }
    }
}

/// Encodes the `zwp_linux_dmabuf_feedback_v1` `format_table` blob (16 bytes per
/// `(format, pad=0, modifier)` entry) and the matching `tranche_formats` `u16`
/// index array in little-endian byte order.
#[must_use]
pub fn encode_format_table() -> (Vec<u8>, Vec<u8>) {
    let mut table = Vec::with_capacity(SUPPORTED_DMABUF_FORMATS.len() * FORMAT_TABLE_ENTRY_BYTES);
    let mut indices = Vec::with_capacity(SUPPORTED_DMABUF_FORMATS.len() * 2);
    for (idx, &fmt) in SUPPORTED_DMABUF_FORMATS.iter().enumerate() {
        table.extend_from_slice(&fmt.fourcc().to_le_bytes());
        table.extend_from_slice(&0_u32.to_le_bytes());
        table.extend_from_slice(&drm_fourcc::DRM_FORMAT_MOD_LINEAR.to_le_bytes());
        indices.extend_from_slice(&(idx as u16).to_le_bytes());
    }
    (table, indices)
}

/// One plane staged via `zwp_linux_buffer_params_v1.add`.
#[derive(Debug, Clone)]
pub struct DmaBufPlane<G> {
    pub buffer: G,
    pub offset: u32,
    pub stride: u32,
    pub modifier: u64,
}

/// Validated single-plane linear `dma-buf` layout metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaBufBufferSpec {
    pub width: u32,
    pub height: u32,
    pub format: DmaBufFormat,
    pub offset: u32,
    pub stride: u32,
    pub modifier: u64,
}

impl DmaBufBufferSpec {
    /// Converts this validated specification to a Helios `ImageLayout`.
    #[must_use]
    pub const fn to_image_layout(self) -> ImageLayout {
        ImageLayout {
            width: self.width,
            height: self.height,
            format: self.format.to_pixel_format(),
            offset: self.offset,
            stride: self.stride,
        }
    }
}

/// Zero-copy GPU-backed `wl_buffer` created via `zwp_linux_dmabuf_v1`.
///
/// Retains the originating [`GpuBufferHandle`] so implicit-sync commits can
/// obtain the latest completion timeline via `buffer.ready()`, alongside the
/// validated immutable `image` capability presented to `helios:system/surface`.
#[derive(Debug, Clone)]
pub struct DmaBufBuffer<G, I> {
    pub buffer: G,
    pub image: I,
    pub spec: DmaBufBufferSpec,
}

/// Outcome of validating and importing staged `zwp_linux_buffer_params_v1` planes.
#[derive(Debug)]
pub enum DmaBufImportFailure {
    /// Fatal Wayland protocol violation (`already_used`, `incomplete`,
    /// `invalid_format`, `invalid_dimensions`, `out_of_bounds`).
    Protocol(ProtocolError),
    /// Non-fatal import rejection (unsupported modifier, unsupported flags, or
    /// backend `ImageBuffer::image` refusal): `create` emits `failed`, while
    /// `create_immed` raises `invalid_wl_buffer`.
    ImportRejected(String),
}

/// Validates staged `zwp_linux_buffer_params_v1` planes and constructs a
/// zero-copy [`DmaBufBuffer`] via [`GpuBufferHandle::create_image`].
pub fn import_dmabuf_buffer<G: GpuBufferHandle>(
    params_id: u32,
    mut planes: BTreeMap<u32, DmaBufPlane<G>>,
    width: i32,
    height: i32,
    format: u32,
    flags: u32,
) -> Result<DmaBufBuffer<G, G::Image>, DmaBufImportFailure> {
    if planes.is_empty() {
        return Err(DmaBufImportFailure::Protocol(ProtocolError::new(
            params_id,
            zwp_linux_buffer_params_v1::ERROR_INCOMPLETE,
            "zwp_linux_buffer_params_v1 has no planes added",
        )));
    }

    if width <= 0 || height <= 0 {
        return Err(DmaBufImportFailure::Protocol(ProtocolError::new(
            params_id,
            zwp_linux_buffer_params_v1::ERROR_INVALID_DIMENSIONS,
            format!("non-positive dmabuf dimensions {width}x{height}"),
        )));
    }
    let width_u32 = width as u32;
    let height_u32 = height as u32;
    if width_u32 > MAX_SURFACE_DIM || height_u32 > MAX_SURFACE_DIM {
        return Err(DmaBufImportFailure::Protocol(ProtocolError::new(
            params_id,
            zwp_linux_buffer_params_v1::ERROR_INVALID_DIMENSIONS,
            format!("dmabuf dimensions {width_u32}x{height_u32} exceed maximum {MAX_SURFACE_DIM}"),
        )));
    }

    let dmabuf_format =
        DmaBufFormat::from_fourcc(format, params_id).map_err(DmaBufImportFailure::Protocol)?;

    // All supported formats are single-plane packed 32-bit formats.
    if planes.len() != 1 || !planes.contains_key(&0) {
        return Err(DmaBufImportFailure::Protocol(ProtocolError::new(
            params_id,
            zwp_linux_buffer_params_v1::ERROR_INCOMPLETE,
            format!(
                "single-plane format {format:#010x} requires exactly plane 0 (got {} plane(s))",
                planes.len()
            ),
        )));
    }

    let plane0 = planes.remove(&0).ok_or_else(|| {
        DmaBufImportFailure::Protocol(ProtocolError::new(
            params_id,
            zwp_linux_buffer_params_v1::ERROR_INCOMPLETE,
            "missing plane 0",
        ))
    })?;

    let row_bytes = u64::from(width_u32) * (BYTES_PER_PIXEL as u64);
    if u64::from(plane0.stride) < row_bytes {
        return Err(DmaBufImportFailure::Protocol(ProtocolError::new(
            params_id,
            zwp_linux_buffer_params_v1::ERROR_OUT_OF_BOUNDS,
            format!(
                "dmabuf stride {} smaller than row bytes {row_bytes}",
                plane0.stride
            ),
        )));
    }

    let extent = u64::from(plane0.stride)
        .checked_mul(u64::from(height_u32))
        .and_then(|bytes| u64::from(plane0.offset).checked_add(bytes))
        .ok_or_else(|| {
            DmaBufImportFailure::Protocol(ProtocolError::new(
                params_id,
                zwp_linux_buffer_params_v1::ERROR_OUT_OF_BOUNDS,
                "dmabuf offset + stride * height overflow",
            ))
        })?;
    let buffer_size = plane0.buffer.size();
    if extent > buffer_size {
        return Err(DmaBufImportFailure::Protocol(ProtocolError::new(
            params_id,
            zwp_linux_buffer_params_v1::ERROR_OUT_OF_BOUNDS,
            format!(
                "dmabuf range {}..{extent} exceeds GpuBuffer size {buffer_size}",
                plane0.offset
            ),
        )));
    }

    if plane0.modifier != drm_fourcc::DRM_FORMAT_MOD_LINEAR {
        return Err(DmaBufImportFailure::ImportRejected(format!(
            "unsupported DRM modifier {:#018x} (only DRM_FORMAT_MOD_LINEAR is supported)",
            plane0.modifier
        )));
    }

    if flags != 0 {
        return Err(DmaBufImportFailure::ImportRejected(format!(
            "unsupported zwp_linux_buffer_params_v1 flags {flags:#x}"
        )));
    }

    let spec = DmaBufBufferSpec {
        width: width_u32,
        height: height_u32,
        format: dmabuf_format,
        offset: plane0.offset,
        stride: plane0.stride,
        modifier: plane0.modifier,
    };

    let image = plane0
        .buffer
        .create_image(spec.to_image_layout())
        .map_err(|err| DmaBufImportFailure::ImportRejected(err.to_string()))?;

    Ok(DmaBufBuffer {
        buffer: plane0.buffer,
        image,
        spec,
    })
}
