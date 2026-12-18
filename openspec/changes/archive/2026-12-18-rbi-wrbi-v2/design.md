# Design: WRBI v2 Media Transport

## Wire Format (`WRBI v2`, 24-byte header)
- `0..4`: Magic `"WRBI"` (`0x57, 0x52, 0x42, 0x49`)
- `4`: Version `2`
- `5`: Format (`2` = H.264 Annex-B)
- `6`: Flags (`bit 0` = `is_keyframe`; bits `1..7` = `0`)
- `7`: Reserved (`0`)
- `8..10`: `width` (`u16` BE)
- `10..12`: `height` (`u16` BE)
- `12..20`: `seq` (`u64` BE)
- `20..24`: `timestamp_ms` (`u32` BE)
- `24..`: Raw H.264 Annex-B Access Unit bytes (SPS/PPS+IDR on keyframe)

## Trust Boundaries & Fallback
1. **No host-side video transcoding**: Warpgate never decodes or re-encodes untrusted guest pixels; it parses only Annex-B start-code NAL unit types (`nal_unit_type` 5 = IDR, 7 = SPS, 8 = PPS) to set `is_keyframe` and enforce GOP-aware shedding.
2. **Guest privilege separation**: `Xvfb` and `ffmpeg` run without `AF_VSOCK` access (`seccomp` / non-vsock); `warpgate-rbi-guest` (UID 0) reads `ffmpeg` stdout, frames Access Units, and serves them over `vsock:3130` verifying `peer_cid == VMADDR_CID_HOST` (`2`).
3. **Automatic fallback to WRBI v1**: If the client does not report `h264_webcodecs: true` (non-Secure Context, unsupported browser) or if `Xvfb`/`ffmpeg` is unavailable in the guest image, the session runs `WRBI v1` (CDP `Page.startScreencast` JPEG).
4. **GOP-aware backpressure**: If any frame with `is_keyframe == false` is dropped by the server outbox or client, `awaiting_keyframe` is set until the next `is_keyframe == true` Access Unit arrives.
