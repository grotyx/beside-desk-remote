/* The small VP9 API rc-codec uses, over libvpx's vpx_codec_* calls. Written against libvpx's own
 * headers, so no struct layout is repeated in Rust. Return values: 0 = ok, else a vpx_codec_err_t
 * (rc_vp9_err_str). */
#include <stdlib.h>
#include <string.h>

#include "vpx_config.h"
#include "vpx_ports/system_state.h"
#include "vpx/vp8cx.h"
#include "vpx/vp8dx.h"
#include "vpx/vpx_decoder.h"
#include "vpx/vpx_encoder.h"

#define TIMEBASE 90000 /* pts in 90 kHz ticks: fps changes need no new timebase */

#if VPX_ARCH_X86_64
/* libvpx calls this to leave MMX state before float code; on x86-64 it is assembly
 * (vpx_ports/emms_mmx.asm, not built). The SSE2+ intrinsics built here use no MMX registers
 * (__m64 only as a pointer type for SSE loads/stores), so there is no state to leave. */
void vpx_clear_system_state(void) {}
#endif

#if VPX_ARCH_X86_64 && defined(_WIN64) && !defined(__GNUC__)
/* MSVC x64 has no inline asm, so vpx_ports/x86.h calls these (float_control_word.asm, not
 * built) around vpx_codec_encode to set x87 double precision. MSVC x64 code does all float
 * math in SSE and never uses the x87 unit, so its control word changes nothing: keep the
 * Windows x64 default (0x27F, 53-bit precision, exceptions masked). */
void vpx_winx64_fldcw(unsigned short mode) { (void)mode; }
unsigned short vpx_winx64_fstcw(void) { return 0x27F; }
#endif

typedef struct {
  vpx_codec_ctx_t ctx;
  vpx_codec_enc_cfg_t cfg;
  vpx_codec_pts_t pts;
  unsigned long duration;
} rc_vp9_enc;

typedef struct {
  vpx_codec_ctx_t ctx;
} rc_vp9_dec;

typedef struct {
  unsigned w, h;
  const unsigned char *planes[3];
  int strides[3];
} rc_vp9_image;

const char *rc_vp9_err_str(int err) {
  return vpx_codec_err_to_string((vpx_codec_err_t)err);
}

static int ctl(vpx_codec_ctx_t *c, int id, int v) {
  return vpx_codec_control_(c, id, v);
}

static unsigned long duration(unsigned fps) { return TIMEBASE / (fps ? fps : 1); }

/* Real-time screen content: CBR, no lag, no frame drops, keyframes only on request. */
int rc_vp9_enc_new(rc_vp9_enc **out, unsigned w, unsigned h, unsigned kbps, unsigned fps,
                   unsigned threads, int cpu_used) {
  int err, log2_tiles = 0;
  rc_vp9_enc *e = calloc(1, sizeof(*e));
  if (!e) return VPX_CODEC_MEM_ERROR;
  err = vpx_codec_enc_config_default(vpx_codec_vp9_cx(), &e->cfg, 0);
  if (err) goto fail;
  e->cfg.g_w = w;
  e->cfg.g_h = h;
  e->cfg.g_timebase.num = 1;
  e->cfg.g_timebase.den = TIMEBASE;
  e->cfg.g_threads = threads;
  e->cfg.g_lag_in_frames = 0;
  e->cfg.g_pass = VPX_RC_ONE_PASS;
  e->cfg.rc_end_usage = VPX_CBR;
  e->cfg.rc_target_bitrate = kbps;
  e->cfg.rc_min_quantizer = 2;
  e->cfg.rc_max_quantizer = 56;
  e->cfg.rc_undershoot_pct = 50;
  e->cfg.rc_overshoot_pct = 50;
  e->cfg.rc_buf_initial_sz = 500;
  e->cfg.rc_buf_optimal_sz = 600;
  e->cfg.rc_buf_sz = 1000;
  e->cfg.rc_dropframe_thresh = 0; /* a dropped frame shows as a freeze; AIMD lowers the rate */
  e->cfg.rc_resize_allowed = 0;
  e->cfg.kf_mode = VPX_KF_DISABLED; /* infinite GOP */
  e->duration = duration(fps);
  err = vpx_codec_enc_init(&e->ctx, vpx_codec_vp9_cx(), &e->cfg, 0);
  if (err) goto fail;
  while ((2u << log2_tiles) <= threads && log2_tiles < 6) log2_tiles++; /* libvpx caps it by width */
  if ((err = ctl(&e->ctx, VP8E_SET_CPUUSED, cpu_used)) ||
      (err = ctl(&e->ctx, VP9E_SET_TUNE_CONTENT, VP9E_CONTENT_SCREEN)) ||
      (err = ctl(&e->ctx, VP9E_SET_ROW_MT, 1)) ||
      (err = ctl(&e->ctx, VP9E_SET_TILE_COLUMNS, log2_tiles)) ||
      (err = ctl(&e->ctx, VP9E_SET_AQ_MODE, 3)) ||
      (err = ctl(&e->ctx, VP8E_SET_STATIC_THRESHOLD, 1)) ||
      (err = ctl(&e->ctx, VP9E_SET_COLOR_SPACE, VPX_CS_BT_709)) ||
      (err = ctl(&e->ctx, VP9E_SET_COLOR_RANGE, VPX_CR_STUDIO_RANGE))) {
    vpx_codec_destroy(&e->ctx);
    goto fail;
  }
  *out = e;
  return 0;
fail:
  free(e);
  return err ? err : VPX_CODEC_ERROR;
}

int rc_vp9_enc_set_rate(rc_vp9_enc *e, unsigned kbps, unsigned fps) {
  e->cfg.rc_target_bitrate = kbps;
  e->duration = duration(fps);
  return vpx_codec_enc_config_set(&e->ctx, &e->cfg);
}

/* One I420 frame of the encoder's size. *data/*len: the compressed frame, valid until the next
 * call on `e` (*len = 0: no frame). */
int rc_vp9_enc_encode(rc_vp9_enc *e, const unsigned char *const planes[3], const int strides[3],
                      int force_key, const unsigned char **data, size_t *len, int *key) {
  vpx_image_t img;
  const vpx_codec_cx_pkt_t *pkt;
  vpx_codec_iter_t iter = NULL;
  int i, err;
  if (!vpx_img_wrap(&img, VPX_IMG_FMT_I420, e->cfg.g_w, e->cfg.g_h, 1, (unsigned char *)planes[0]))
    return VPX_CODEC_INVALID_PARAM;
  for (i = 0; i < 3; i++) {
    img.planes[i] = (unsigned char *)planes[i];
    img.stride[i] = strides[i];
  }
  err = vpx_codec_encode(&e->ctx, &img, e->pts, e->duration, force_key ? VPX_EFLAG_FORCE_KF : 0,
                         VPX_DL_REALTIME);
  if (err) return err;
  e->pts += e->duration;
  *len = 0;
  while ((pkt = vpx_codec_get_cx_data(&e->ctx, &iter)) != NULL) {
    if (pkt->kind != VPX_CODEC_CX_FRAME_PKT) continue;
    if (*len) return VPX_CODEC_ERROR; /* no lag, no layers: one frame per call */
    *data = pkt->data.frame.buf;
    *len = pkt->data.frame.sz;
    *key = (pkt->data.frame.flags & VPX_FRAME_IS_KEY) != 0;
  }
  return 0;
}

void rc_vp9_enc_free(rc_vp9_enc *e) {
  vpx_codec_destroy(&e->ctx);
  free(e);
}

int rc_vp9_dec_new(rc_vp9_dec **out, unsigned threads) {
  vpx_codec_dec_cfg_t cfg = {0};
  int err;
  rc_vp9_dec *d = calloc(1, sizeof(*d));
  if (!d) return VPX_CODEC_MEM_ERROR;
  cfg.threads = threads;
  err = vpx_codec_dec_init(&d->ctx, vpx_codec_vp9_dx(), &cfg, 0);
  if (!err && threads > 1 && (err = ctl(&d->ctx, VP9D_SET_ROW_MT, 1))) vpx_codec_destroy(&d->ctx);
  if (err) {
    free(d);
    return err;
  }
  *out = d;
  return 0;
}

/* 8-bit 4:2:0 only (profile 0, what the encoder makes); anything else is an error. out->w = 0:
 * no frame to show. The planes stay valid until the next call on `d`. */
int rc_vp9_dec_decode(rc_vp9_dec *d, const unsigned char *data, size_t len, rc_vp9_image *out) {
  vpx_codec_iter_t iter = NULL;
  const vpx_image_t *img;
  int i, err;
  memset(out, 0, sizeof(*out));
  if (len > 0xffffffffu) return VPX_CODEC_INVALID_PARAM;
  err = vpx_codec_decode(&d->ctx, data, (unsigned int)len, NULL, 0);
  if (err) return err;
  img = vpx_codec_get_frame(&d->ctx, &iter);
  if (!img) return 0;
  if (img->fmt != VPX_IMG_FMT_I420 || img->bit_depth != 8 || img->x_chroma_shift != 1 ||
      img->y_chroma_shift != 1)
    return VPX_CODEC_UNSUP_BITSTREAM;
  out->w = img->d_w;
  out->h = img->d_h;
  for (i = 0; i < 3; i++) {
    out->planes[i] = img->planes[i];
    out->strides[i] = img->stride[i];
  }
  return 0;
}

void rc_vp9_dec_free(rc_vp9_dec *d) {
  vpx_codec_destroy(&d->ctx);
  free(d);
}
