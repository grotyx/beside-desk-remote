//! Offscreen I420 render readback: colour bars through the viewer's WGSL renderer on a CPU adapter
//! (lavapipe/llvmpipe here), packed and padded-stride frames, linear and sRGB targets.
use bytes::Bytes;
use eframe::egui_wgpu::wgpu;
use rc_core::{Frame, PixelFormat};
use rc_ui::viewer::render;

const W: u32 = 128;
const H: u32 = 64;
const BARS: [(u8, u8, u8); 8] = [
    (255, 255, 255),
    (255, 255, 0),
    (0, 255, 255),
    (0, 255, 0),
    (255, 0, 255),
    (255, 0, 0),
    (0, 0, 255),
    (16, 16, 16),
];

/// BT.709 limited range, same matrix as the shader.
fn yuv((r, g, b): (u8, u8, u8)) -> (u8, u8, u8) {
    let (r, g, b) = (
        f32::from(r) / 255.0,
        f32::from(g) / 255.0,
        f32::from(b) / 255.0,
    );
    let y = 0.2126 * r + 0.7152 * g + 0.0722 * b;
    let (u, v) = ((b - y) / 1.8556, (r - y) / 1.5748);
    let q = |x: f32| x.round().clamp(0.0, 255.0) as u8;
    (
        q(16.0 + 219.0 * y),
        q(128.0 + 224.0 * u),
        q(128.0 + 224.0 * v),
    )
}

/// Colour-bar I420 frame. `pad` adds row padding and gaps between planes (filled with junk).
fn bars(pad: bool) -> Frame {
    let (ys, cs) = if pad {
        (W + 40, W / 2 + 24)
    } else {
        (W, W / 2)
    };
    let gap = if pad { 7 } else { 0 };
    let y_off = gap;
    let u_off = y_off + ys * H + gap;
    let v_off = u_off + cs * (H / 2) + gap;
    let mut d = vec![0xAAu8; (v_off + cs * (H / 2) + gap) as usize];
    let bar = |x: u32| BARS[(x * 8 / W) as usize];
    for y in 0..H {
        for x in 0..W {
            d[(y_off + y * ys + x) as usize] = yuv(bar(x)).0;
        }
    }
    for y in 0..H / 2 {
        for x in 0..W / 2 {
            let (_, u, v) = yuv(bar(x * 2));
            d[(u_off + y * cs + x) as usize] = u;
            d[(v_off + y * cs + x) as usize] = v;
        }
    }
    Frame {
        display: 0,
        width: W,
        height: H,
        format: PixelFormat::I420,
        data: Bytes::from(d),
        offsets: [y_off, u_off, v_off],
        strides: [ys, cs, cs],
        capture_ts_us: 0,
    }
}

fn device() -> (wgpu::Device, wgpu::Queue) {
    let instance = wgpu::Instance::new(wgpu::InstanceDescriptor::new_without_display_handle());
    let adapters = pollster::block_on(instance.enumerate_adapters(wgpu::Backends::all()));
    // CPU rasterizer first: deterministic and present on headless CI (no GPU assumed)
    let adapter = adapters
        .into_iter()
        .min_by_key(|a| match a.get_info().device_type {
            wgpu::DeviceType::Cpu => 0,
            _ => 1,
        })
        .expect("no wgpu adapter (install mesa lavapipe/llvmpipe)");
    let info = adapter.get_info();
    eprintln!(
        "adapter: {} ({:?}, {:?})",
        info.name, info.backend, info.device_type
    );
    pollster::block_on(adapter.request_device(&wgpu::DeviceDescriptor::default())).expect("device")
}

fn render(
    dev: &wgpu::Device,
    q: &wgpu::Queue,
    f: &Frame,
    format: wgpu::TextureFormat,
    crop: Option<[f32; 4]>,
) -> Vec<u8> {
    let mut r = render::I420Renderer::new(dev, format);
    r.upload(dev, q, f).expect("upload");
    if let Some(crop) = crop {
        r.set_crop(q, crop);
    }
    let target = dev.create_texture(&wgpu::TextureDescriptor {
        label: None,
        size: wgpu::Extent3d {
            width: W,
            height: H,
            depth_or_array_layers: 1,
        },
        mip_level_count: 1,
        sample_count: 1,
        dimension: wgpu::TextureDimension::D2,
        format,
        usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::COPY_SRC,
        view_formats: &[],
    });
    let view = target.create_view(&Default::default());
    let row = W * 4; // 512, already a multiple of 256
    let buf = dev.create_buffer(&wgpu::BufferDescriptor {
        label: None,
        size: u64::from(row * H),
        usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
        mapped_at_creation: false,
    });
    let mut enc = dev.create_command_encoder(&Default::default());
    {
        let mut rp = enc.begin_render_pass(&wgpu::RenderPassDescriptor {
            label: None,
            color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                view: &view,
                depth_slice: None,
                resolve_target: None,
                ops: wgpu::Operations {
                    load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                    store: wgpu::StoreOp::Store,
                },
            })],
            depth_stencil_attachment: None,
            timestamp_writes: None,
            occlusion_query_set: None,
            multiview_mask: None,
        });
        r.draw(&mut rp);
    }
    enc.copy_texture_to_buffer(
        wgpu::TexelCopyTextureInfo {
            texture: &target,
            mip_level: 0,
            origin: wgpu::Origin3d::ZERO,
            aspect: wgpu::TextureAspect::All,
        },
        wgpu::TexelCopyBufferInfo {
            buffer: &buf,
            layout: wgpu::TexelCopyBufferLayout {
                offset: 0,
                bytes_per_row: Some(row),
                rows_per_image: Some(H),
            },
        },
        wgpu::Extent3d {
            width: W,
            height: H,
            depth_or_array_layers: 1,
        },
    );
    q.submit([enc.finish()]);
    buf.slice(..)
        .map_async(wgpu::MapMode::Read, |r| r.expect("map"));
    dev.poll(wgpu::PollType::wait_indefinitely()).expect("poll");
    buf.slice(..).get_mapped_range().expect("mapped").to_vec()
}

#[test]
fn color_bars_readback() {
    let (dev, q) = device();
    for format in [
        wgpu::TextureFormat::Rgba8Unorm,
        wgpu::TextureFormat::Rgba8UnormSrgb,
    ] {
        for pad in [false, true] {
            let px = render(&dev, &q, &bars(pad), format, None);
            for (i, &want) in BARS.iter().enumerate() {
                let x = i as u32 * (W / 8) + W / 16; // bar centre, away from chroma blending at edges
                for y in [1, H / 2, H - 2] {
                    let o = ((y * W + x) * 4) as usize;
                    let got = (px[o], px[o + 1], px[o + 2]);
                    let d = |a: u8, b: u8| a.abs_diff(b);
                    assert!(
                        d(got.0, want.0) <= 4 && d(got.1, want.1) <= 4 && d(got.2, want.2) <= 4,
                        "{format:?} pad={pad} bar {i} y {y}: got {got:?} want {want:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn rejects_bad_frames() {
    let (dev, q) = device();
    let mut r = render::I420Renderer::new(&dev, wgpu::TextureFormat::Rgba8Unorm);
    let mut f = bars(false);
    f.strides[1] = W / 2 - 1; // stride shorter than the row
    assert!(r.upload(&dev, &q, &f).is_err());
    let mut f = bars(false);
    f.data = f.data.slice(..f.data.len() - 1); // last chroma row truncated
    assert!(r.upload(&dev, &q, &f).is_err());
    let f = Frame {
        format: PixelFormat::Bgra8,
        ..bars(false)
    };
    assert!(r.upload(&dev, &q, &f).is_err());
}

#[test]
fn cropped_render_samples_the_selected_region() {
    let (dev, q) = device();
    let image = render(
        &dev,
        &q,
        &bars(false),
        wgpu::TextureFormat::Rgba8Unorm,
        Some([0.53, 0.25, 0.05, 0.5]),
    );
    // Crop the center of the magenta bar and fill the viewport with it.
    for x in [0, W / 2, W - 1] {
        let at = ((H / 2 * W + x) * 4) as usize;
        assert!(image[at] >= 251 && image[at + 1] <= 4 && image[at + 2] >= 251);
    }
}
