# Vendored libopus

The source subset comes from the [Xiph libopus 1.6.1 release](https://opus-codec.org/downloads/).
The upstream tarball SHA-256 is
`6ffcb593207be92584df15b32466ed64bbec99109f007c82205f0194572411a1`.

`sources.txt` selects the portable CELT, SILK and Opus sources and the floating-point groups from the upstream manifests.
The build omits optional machine-learning, assembly and SIMD sources. The upstream COPYING file includes the patent grant references.
Check the upstream source and advisories explicitly when updating, since Cargo tracks only this wrapper.

Two SILK concealment fixes are backported in `opus/src/opus_decoder.c`.
[51bd2e6](https://gitlab.xiph.org/xiph/opus/-/commit/51bd2e649f4516d103ab9a7f22a768595621e847)
avoids an uninitialized range read.
[2fdc185](https://gitlab.xiph.org/xiph/opus/-/commit/2fdc185da0902ea72b7df23773c6fa31bd8c28fb)
bounds the zero-fill when concealment fails.
