//! B8-PKG: writes the app icon set the installers use, from the same mark as the title bar icon
//! (`rc_ui::app_icon_rgba`). Run from the repository root after changing the mark:
//!
//!     cargo run -p rc-ui --example app_icons -- packaging/icons
//!
//! Output: `besidedesk-<N>.png` (Linux hicolor sizes), `besidedesk.ico` (Windows, PNG entries,
//! Vista and later) and `besidedesk.icns` (macOS, PNG entries, 10.7 and later; no `iconutil`).

use std::path::PathBuf;

const PNG_SIZES: [u32; 8] = [16, 24, 32, 48, 64, 128, 256, 512];
const ICO_SIZES: [u32; 7] = [16, 24, 32, 48, 64, 128, 256];
/// OSType -> pixel size (Apple "icns" PNG types; ic11..ic14 are the @2x variants).
const ICNS_TYPES: [(&[u8; 4], u32); 11] = [
    (b"icp4", 16),
    (b"icp5", 32),
    (b"icp6", 64),
    (b"ic07", 128),
    (b"ic08", 256),
    (b"ic09", 512),
    (b"ic10", 1024),
    (b"ic11", 32),
    (b"ic12", 64),
    (b"ic13", 256),
    (b"ic14", 1024),
];

fn png(n: u32) -> Vec<u8> {
    let rgba = rc_ui::app_icon_rgba(n as usize);
    let mut out = Vec::new();
    let mut e = png::Encoder::new(&mut out, n, n);
    e.set_color(png::ColorType::Rgba);
    e.set_depth(png::BitDepth::Eight);
    e.write_header()
        .and_then(|mut w| w.write_image_data(&rgba))
        .expect("png encode");
    // self-check: decodes back to the same pixels
    let mut r = png::Decoder::new(std::io::Cursor::new(&out))
        .read_info()
        .expect("png decode");
    let mut back = vec![0; rgba.len()];
    r.next_frame(&mut back).expect("png frame");
    assert_eq!(back, rgba, "{n}px round trip");
    out
}

/// ICONDIR + ICONDIRENTRY[] + PNG data (width/height byte 0 = 256).
fn ico(imgs: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let count = u16::try_from(imgs.len()).expect("ico count");
    let mut out = [0u16, 1, count]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect::<Vec<_>>();
    let mut offset = 6 + 16 * imgs.len();
    for (n, data) in imgs {
        let dim = u8::try_from(*n).unwrap_or(0);
        out.extend([dim, dim, 0, 0]);
        out.extend(1u16.to_le_bytes()); // planes
        out.extend(32u16.to_le_bytes()); // bits per pixel
        out.extend(u32::try_from(data.len()).expect("ico size").to_le_bytes());
        out.extend(u32::try_from(offset).expect("ico offset").to_le_bytes());
        offset += data.len();
    }
    imgs.iter().for_each(|(_, d)| out.extend(d));
    out
}

/// "icns" + total length, then per entry: OSType + entry length (8 + data) + data, big-endian.
fn icns(entries: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (ty, data) in entries {
        body.extend(*ty);
        body.extend(
            u32::try_from(8 + data.len())
                .expect("icns size")
                .to_be_bytes(),
        );
        body.extend(data);
    }
    let mut out = b"icns".to_vec();
    out.extend(
        u32::try_from(8 + body.len())
            .expect("icns size")
            .to_be_bytes(),
    );
    out.extend(body);
    out
}

fn main() {
    let dir = PathBuf::from(
        std::env::args()
            .nth(1)
            .unwrap_or_else(|| "packaging/icons".into()),
    );
    std::fs::create_dir_all(&dir).expect("output folder");
    let write = |name: &str, data: &[u8]| {
        let p = dir.join(name);
        std::fs::write(&p, data).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        println!("{} ({} bytes)", p.display(), data.len());
    };
    for n in PNG_SIZES {
        write(&format!("besidedesk-{n}.png"), &png(n));
    }

    let ico_imgs: Vec<_> = ICO_SIZES.iter().map(|&n| (n, png(n))).collect();
    let ico = ico(&ico_imgs);
    // self-check: the directory points at each PNG
    assert_eq!(&ico[..6], &[0, 0, 1, 0, ICO_SIZES.len() as u8, 0]);
    for (i, (n, data)) in ico_imgs.iter().enumerate() {
        let e = &ico[6 + 16 * i..6 + 16 * (i + 1)];
        let off = u32::from_le_bytes(e[12..16].try_into().unwrap()) as usize;
        assert_eq!(e[0], if *n == 256 { 0 } else { *n as u8 });
        assert_eq!(&ico[off..off + data.len()], &data[..]);
    }
    write("besidedesk.ico", &ico);

    let entries: Vec<_> = ICNS_TYPES.iter().map(|&(t, n)| (t, png(n))).collect();
    let icns = icns(&entries);
    // self-check: walking the entry lengths lands exactly on the end
    assert_eq!(&icns[..4], b"icns");
    assert_eq!(
        u32::from_be_bytes(icns[4..8].try_into().unwrap()) as usize,
        icns.len()
    );
    let (mut at, mut seen) = (8, 0);
    while at < icns.len() {
        let len = u32::from_be_bytes(icns[at + 4..at + 8].try_into().unwrap()) as usize;
        assert_eq!(&icns[at + 8..at + 12], b"\x89PNG");
        (at, seen) = (at + len, seen + 1);
    }
    assert_eq!((at, seen), (icns.len(), ICNS_TYPES.len()));
    write("besidedesk.icns", &icns);
}
