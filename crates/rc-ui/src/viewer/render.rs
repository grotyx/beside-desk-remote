//! I420 -> RGB renderer: three R8 planes, BT.709 limited range WGSL (ported from spikes/s3-ui/src/video.rs).
//! Draws a full-viewport triangle; the caller sets the viewport to the video rect.
//! Only wgpu + rc-core types, so the offscreen test can include this file directly.

use eframe::egui_wgpu::wgpu;
use rc_core::{Frame, PixelFormat};

const SHADER: &str = r#"
@group(0) @binding(0) var ty: texture_2d<f32>;
@group(0) @binding(1) var tu: texture_2d<f32>;
@group(0) @binding(2) var tv: texture_2d<f32>;
@group(0) @binding(3) var smp: sampler;
@group(0) @binding(4) var<uniform> crop: vec4<f32>;

struct VsOut { @builtin(position) pos: vec4<f32>, @location(0) uv: vec2<f32> };

@vertex fn vs(@builtin(vertex_index) i: u32) -> VsOut {
    var p = array<vec2<f32>, 3>(vec2(-1.0, -1.0), vec2(3.0, -1.0), vec2(-1.0, 3.0));
    var o: VsOut;
    o.pos = vec4(p[i], 0.0, 1.0);
    o.uv = vec2((p[i].x + 1.0) * 0.5, 1.0 - (p[i].y + 1.0) * 0.5);
    return o;
}

@fragment fn fs(in: VsOut) -> @location(0) vec4<f32> {
    let uv = crop.xy + in.uv * crop.zw;
    let y = (textureSample(ty, smp, uv).r - 16.0 / 255.0) * (255.0 / 219.0);
    let u = (textureSample(tu, smp, uv).r - 128.0 / 255.0) * (255.0 / 224.0);
    let v = (textureSample(tv, smp, uv).r - 128.0 / 255.0) * (255.0 / 224.0);
    let rgb = vec3(y + 1.5748 * v, y - 0.1873 * u - 0.4681 * v, y + 1.8556 * u);
    let c = clamp(rgb, vec3(0.0), vec3(1.0));
    // sRGB target: hardware re-encodes, so hand it linear values
    if (SRGB_TARGET) {
        return vec4(select(pow((c + 0.055) / 1.055, vec3(2.4)), c / 12.92, c <= vec3(0.04045)), 1.0);
    }
    return vec4(c, 1.0);
}
"#;

struct Planes {
    size: (u32, u32),
    tex: [wgpu::Texture; 3],
    bind: wgpu::BindGroup,
}

pub struct I420Renderer {
    pipeline: wgpu::RenderPipeline,
    layout: wgpu::BindGroupLayout,
    sampler: wgpu::Sampler,
    planes: Option<Planes>,
    crop: wgpu::Buffer,
}

impl I420Renderer {
    pub fn new(device: &wgpu::Device, target: wgpu::TextureFormat) -> Self {
        let module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("i420"),
            source: wgpu::ShaderSource::Wgsl(
                format!("const SRGB_TARGET: bool = {};\n{SHADER}", target.is_srgb()).into(),
            ),
        });
        let tex_entry = |binding| wgpu::BindGroupLayoutEntry {
            binding,
            visibility: wgpu::ShaderStages::FRAGMENT,
            ty: wgpu::BindingType::Texture {
                sample_type: wgpu::TextureSampleType::Float { filterable: true },
                view_dimension: wgpu::TextureViewDimension::D2,
                multisampled: false,
            },
            count: None,
        };
        let layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("i420"),
            entries: &[
                tex_entry(0),
                tex_entry(1),
                tex_entry(2),
                wgpu::BindGroupLayoutEntry {
                    binding: 3,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 4,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
            ],
        });
        let pl = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("i420"),
            bind_group_layouts: &[Some(&layout)],
            immediate_size: 0,
        });
        let pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("i420"),
            layout: Some(&pl),
            vertex: wgpu::VertexState {
                module: &module,
                entry_point: Some("vs"),
                compilation_options: Default::default(),
                buffers: &[],
            },
            primitive: wgpu::PrimitiveState::default(),
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            fragment: Some(wgpu::FragmentState {
                module: &module,
                entry_point: Some("fs"),
                compilation_options: Default::default(),
                targets: &[Some(wgpu::ColorTargetState {
                    format: target,
                    blend: None,
                    write_mask: wgpu::ColorWrites::ALL,
                })],
            }),
            multiview_mask: None,
            cache: None,
        });
        let sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            mag_filter: wgpu::FilterMode::Linear,
            min_filter: wgpu::FilterMode::Linear,
            ..Default::default()
        });
        use wgpu::util::DeviceExt;
        let crop = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some("video crop"),
            contents: [0.0_f32, 0.0, 1.0, 1.0]
                .map(f32::to_ne_bytes)
                .as_flattened(),
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
        });
        Self {
            crop,
            pipeline,
            layout,
            sampler,
            planes: None,
        }
    }

    /// Uploads one decoded frame (strides/offsets honoured). Invalid or non-I420 frames are refused and the
    /// previous picture stays. Textures are reallocated only when the size changes.
    pub fn upload(
        &mut self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        f: &Frame,
    ) -> Result<(), &'static str> {
        if f.format != PixelFormat::I420 {
            return Err("not I420");
        }
        f.validate().map_err(|_| "invalid frame")?;
        let (w, h) = (f.width, f.height);
        if self.planes.as_ref().is_none_or(|p| p.size != (w, h)) {
            self.planes = Some(self.alloc(device, w, h));
        }
        let planes = self.planes.as_ref().expect("allocated above");
        for (i, tex) in planes.tex.iter().enumerate() {
            let (pw, ph) = if i == 0 { (w, h) } else { (w / 2, h / 2) };
            queue.write_texture(
                wgpu::TexelCopyTextureInfo {
                    texture: tex,
                    mip_level: 0,
                    origin: wgpu::Origin3d::ZERO,
                    aspect: wgpu::TextureAspect::All,
                },
                &f.data,
                wgpu::TexelCopyBufferLayout {
                    offset: u64::from(f.offsets[i]),
                    bytes_per_row: Some(f.strides[i]),
                    rows_per_image: Some(ph),
                },
                wgpu::Extent3d {
                    width: pw,
                    height: ph,
                    depth_or_array_layers: 1,
                },
            );
        }
        Ok(())
    }

    pub fn set_crop(&self, queue: &wgpu::Queue, crop: [f32; 4]) {
        queue.write_buffer(&self.crop, 0, crop.map(f32::to_ne_bytes).as_flattened());
    }

    /// No-op before the first upload.
    pub fn draw(&self, rp: &mut wgpu::RenderPass<'_>) {
        let Some(p) = &self.planes else { return };
        rp.set_pipeline(&self.pipeline);
        rp.set_bind_group(0, &p.bind, &[]);
        rp.draw(0..3, 0..1);
    }

    fn alloc(&self, device: &wgpu::Device, w: u32, h: u32) -> Planes {
        let mk = |w, h| {
            device.create_texture(&wgpu::TextureDescriptor {
                label: Some("i420 plane"),
                size: wgpu::Extent3d {
                    width: w,
                    height: h,
                    depth_or_array_layers: 1,
                },
                mip_level_count: 1,
                sample_count: 1,
                dimension: wgpu::TextureDimension::D2,
                format: wgpu::TextureFormat::R8Unorm,
                usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
                view_formats: &[],
            })
        };
        let tex = [mk(w, h), mk(w / 2, h / 2), mk(w / 2, h / 2)];
        let views: Vec<_> = tex
            .iter()
            .map(|t| t.create_view(&Default::default()))
            .collect();
        let bind = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("i420"),
            layout: &self.layout,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: wgpu::BindingResource::TextureView(&views[0]),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: wgpu::BindingResource::TextureView(&views[1]),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: wgpu::BindingResource::TextureView(&views[2]),
                },
                wgpu::BindGroupEntry {
                    binding: 3,
                    resource: wgpu::BindingResource::Sampler(&self.sampler),
                },
                wgpu::BindGroupEntry {
                    binding: 4,
                    resource: self.crop.as_entire_binding(),
                },
            ],
        });
        Planes {
            size: (w, h),
            tex,
            bind,
        }
    }
}
