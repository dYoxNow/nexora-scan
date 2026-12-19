use serde::{Deserialize, Serialize};
pub mod image;
#[path = "../../native/mark.rs"]
pub(crate) mod mark;
pub mod offline;
pub mod pages;
pub mod pdf;
pub mod review;
mod typeface;
pub use pages::{Op, Page, Paper};
pub use pdf::pdf;
static REGULAR_BYTES: [u8; 656568] = *include_bytes!("../../assets/lato-regular.ttf");
static BOLD_BYTES: [u8; 656544] = *include_bytes!("../../assets/lato-bold.ttf");
static BACKUP_BYTES: [u8; 3137674] = *include_bytes!("../../assets/unifont-15.0.06.ttf.zlib");
pub const REGULAR: &[u8] = &REGULAR_BYTES;
pub const BOLD: &[u8] = &BOLD_BYTES;
const UNIFONT_ZLIB: &[u8] = &BACKUP_BYTES;
pub(crate) fn fallback_ttf() -> &'static [u8] {
    use std::{io::Read, sync::LazyLock};
    static DATA: LazyLock<Vec<u8>> = LazyLock::new(|| {
        const LEN: usize = 12_452_236;
        let mut bytes = Vec::with_capacity(LEN);
        flate2::read::ZlibDecoder::new(UNIFONT_ZLIB)
            .take(LEN as u64 + 1)
            .read_to_end(&mut bytes)
            .expect("verified embedded Unifont");
        assert_eq!(bytes.len(), LEN);
        bytes
    });
    DATA.as_slice()
}

/// Znak aplikacji do stopki raportu (ten sam co ikona .exe).
pub(crate) fn app_mark() -> std::sync::Arc<image::Image> {
    use std::sync::{Arc, LazyLock};
    static MARK: LazyLock<Arc<image::Image>> = LazyLock::new(|| {
        let size = 48;
        let data = mark::rgba(size);
        let mut rgb = Vec::with_capacity(size * size * 3);
        let mut alpha = Vec::with_capacity(size * size);
        for px in data.as_chunks::<4>().0 {
            rgb.extend_from_slice(&px[..3]);
            alpha.push(px[3]);
        }
        Arc::new(image::Image::Raw {
            w: size as u32,
            h: size as u32,
            rgb,
            alpha: Some(alpha),
        })
    });
    Arc::clone(&MARK)
}
