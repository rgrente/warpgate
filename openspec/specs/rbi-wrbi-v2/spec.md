# rbi-wrbi-v2 Specification

## Purpose

Defines the WRBI v2 low-latency H.264 media transport over WebSockets with client WebCodecs negotiation, automatic WRBI v1 JPEG fallback, and GOP-aware delta frame shedding under backpressure.

## Requirements

### Requirement: WRBI v2 Capability Negotiation and Fallback
The RBI WebSocket protocol SHALL negotiate `WebCodecs` H.264 support from the client and fall back to `WRBI v1` JPEG when unsupported.

#### Scenario: Unsupported client falls back to WRBI v1
- **WHEN** a browser client connects without sending `MediaCapabilities { h264_webcodecs: true }`
- **THEN** the session SHALL stream `WRBI v1` JPEG frames via CDP `Page.startScreencast`

### Requirement: GOP-Aware Delta Frame Shedding
When streaming `WRBI v2` H.264 frames, the server outbox SHALL preserve decoder reference integrity under backpressure.

#### Scenario: Delta frame dropped under congestion
- **WHEN** a non-keyframe (`is_keyframe == false`) is shed due to outbox saturation
- **THEN** all subsequent non-keyframe packets SHALL be skipped until the next `is_keyframe == true` Access Unit
