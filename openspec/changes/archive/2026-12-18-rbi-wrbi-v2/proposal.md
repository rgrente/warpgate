# Proposal: WRBI v2 Media Transport (Guest H.264 + WebCodecs)

## Why
Spike `spikes/media-wrbi-v2` demonstrated that at 1080p under a 2-vCPU cap, CDP `Page.startScreencast` (JPEG q=70) consumes **31.5 Mbps** and **146.8% CPU**, while CDP WebP saturates both vCPUs (**202.8% CPU**) at 6.5 fps. By contrast, `Xvfb + x11grab + libx264 (ultrafast, zerolatency)` achieved **23.1 fps** at **2.38 Mbps** (13.2x bandwidth reduction) and **65.7% CPU** (2.2x CPU reduction) within 1,221 MiB RSS.

## What Changes
- Define **WRBI v2** binary WebSocket framing (`"WRBI"`, version `2`, H.264 Annex-B, `is_keyframe` flag, `width`, `height`, `seq`, `timestamp_us`).
- Add client capability negotiation (`MediaCapabilities { h264_webcodecs }`) and keyframe request (`RequestKeyframe`) to `RbiClientMessage`, with automatic fallback to **WRBI v1** (CDP JPEG) when the client lacks Secure Context / H.264 `VideoDecoder`.
- Implement **GOP-aware backpressure** in `warpgate-rbi` so dropping a delta frame sheds subsequent delta frames until the next IDR keyframe.
- Add optional guest-side `Xvfb + ffmpeg libx264` capture in `warpgate-rbi-guest` (UID-0 supervised, `vsock:3130` media stream with `peer_cid == VMADDR_CID_HOST`, Chromium remaining UID 1000 with `AF_VSOCK` blocked).

## Impact
- `warpgate-rbi`: WRBI v2 frame encoding, GOP-aware shedding, `MediaCapabilities` / `RequestKeyframe` handling, optional vsock media stream reader.
- `warpgate-rbi-broker`: guest `Xvfb + ffmpeg` supervision + `vsock:3130` H.264 Annex-B AU framer + broker vsock/UDS media bridge.
- `warpgate-web`: `WebRbi.svelte` `VideoDecoder` (`avc1.42E01F` / Annex-B) pipeline with `WRBI v1` JPEG fallback.
