//! Owned GPU images and presentation-only image buffers shared by rendering,
//! cross-ABI IPC, surfaces, and display scanout.

use crate::bindings::helios::system::gpu as raw;

pub use raw::{ImageLayout, PixelFormat};

/// Presentation-only reference to a GPU blob's storage (for example an
/// imported Linux `dma-buf`), retaining the backing blob until dropped.
pub struct ImageBuffer {
    raw: raw::ImageBuffer,
}

impl From<raw::ImageBuffer> for ImageBuffer {
    fn from(raw: raw::ImageBuffer) -> Self {
        Self { raw }
    }
}

impl ImageBuffer {
    /// Total byte size of the backing GPU blob.
    pub fn size(&self) -> u64 {
        self.raw.size()
    }

    /// Validate a linear pixel layout and mint an immutable [`Image`].
    pub fn image(&self, layout: ImageLayout) -> Result<Image, raw::Error> {
        self.raw.image(layout).map(Image::from)
    }

    /// Implicit completion timeline for the most recent rendering work
    /// targeting this buffer (value 1 means ready).
    #[cfg(feature = "sync")]
    pub fn ready(&self) -> crate::sync::Timeline {
        crate::sync::Timeline::from(self.raw.ready())
    }

    pub fn handle(&self) -> &raw::ImageBuffer {
        &self.raw
    }

    pub fn into_raw(self) -> raw::ImageBuffer {
        self.raw
    }
}

/// Validated image storage retained independently of its originating blob.
pub struct Image {
    raw: raw::Image,
}

impl From<raw::Image> for Image {
    fn from(raw: raw::Image) -> Self {
        Self { raw }
    }
}

impl Image {
    pub fn layout(&self) -> ImageLayout {
        raw::describe_image(&self.raw)
    }

    pub fn handle(&self) -> &raw::Image {
        &self.raw
    }

    pub fn into_raw(self) -> raw::Image {
        self.raw
    }
}
