#include "opus.h"

int rc_opus_configure(OpusEncoder *encoder) {
    int status = opus_encoder_ctl(encoder, OPUS_SET_BITRATE(64000));
    if (status != OPUS_OK) return status;
    return opus_encoder_ctl(encoder, OPUS_SET_VBR(0));
}

int rc_opus_decoder_reset(OpusDecoder *decoder) {
    return opus_decoder_ctl(decoder, OPUS_RESET_STATE);
}
