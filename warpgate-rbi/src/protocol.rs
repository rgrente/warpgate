use serde::{Deserialize, Serialize};
use warpgate_web_clients_common::{SessionPhase, Sheddable};

/// Binary WebSocket frame magic prefix shared by WRBI v1 and WRBI v2 frames.
pub const WRBI_MAGIC: &[u8; 4] = b"WRBI";
/// WRBI v2 protocol version byte.
pub const WRBI_V2_VERSION: u8 = 2;
/// WRBI v2 format byte for raw H.264 Annex-B Access Units.
pub const WRBI_V2_FORMAT_H264_ANNEX_B: u8 = 2;
/// WRBI v2 header flag bit 0: set when the Access Unit contains an IDR or SPS NALU.
pub const WRBI_V2_FLAG_KEYFRAME: u8 = 0x01;
/// Fixed length of a WRBI v2 binary header in bytes.
pub const WRBI_V2_HEADER_LEN: usize = 24;

/// Parsed 24-byte `WRBI v2` binary media header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrbiV2Header {
    pub format: u8,
    pub is_keyframe: bool,
    pub width: u16,
    pub height: u16,
    pub seq: u64,
    pub timestamp_ms: u32,
}

/// Encodes a raw H.264 Annex-B Access Unit with the 24-byte `WRBI v2` binary header:
/// - `0..4`: Magic `"WRBI"` (`0x57, 0x52, 0x42, 0x49`)
/// - `4`: Version `2`
/// - `5`: Format (`2` = H.264 Annex-B)
/// - `6`: Flags (`bit 0` = `is_keyframe`; bits `1..7` = `0`)
/// - `7`: Reserved (`0`)
/// - `8..10`: `width` (`u16` BE)
/// - `10..12`: `height` (`u16` BE)
/// - `12..20`: `seq` (`u64` BE)
/// - `20..24`: `timestamp_ms` (`u32` BE)
/// - `24..`: Raw H.264 Annex-B Access Unit bytes
pub fn encode_wrbi_v2_h264_frame(
    annex_b: &[u8],
    width: u16,
    height: u16,
    seq: u64,
    timestamp_ms: u32,
    is_keyframe: bool,
) -> Vec<u8> {
    let flags = if is_keyframe {
        WRBI_V2_FLAG_KEYFRAME
    } else {
        0
    };
    let mut buf = Vec::with_capacity(WRBI_V2_HEADER_LEN + annex_b.len());
    buf.extend_from_slice(WRBI_MAGIC);
    buf.push(WRBI_V2_VERSION);
    buf.push(WRBI_V2_FORMAT_H264_ANNEX_B);
    buf.push(flags);
    buf.push(0u8); // reserved
    buf.extend_from_slice(&width.to_be_bytes());
    buf.extend_from_slice(&height.to_be_bytes());
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(&timestamp_ms.to_be_bytes());
    buf.extend_from_slice(annex_b);
    buf
}

/// Decodes and validates a 24-byte `WRBI v2` binary header, returning `(header, payload_slice)`.
pub fn decode_wrbi_v2_header(frame: &[u8]) -> Option<(WrbiV2Header, &[u8])> {
    let (header_bytes, payload) = frame.split_at_checked(WRBI_V2_HEADER_LEN)?;
    let [
        m0,
        m1,
        m2,
        m3,
        version,
        format,
        flags,
        reserved,
        w0,
        w1,
        h0,
        h1,
        s0,
        s1,
        s2,
        s3,
        s4,
        s5,
        s6,
        s7,
        t0,
        t1,
        t2,
        t3,
    ] = <[u8; WRBI_V2_HEADER_LEN]>::try_from(header_bytes).ok()?;
    if [m0, m1, m2, m3] != *WRBI_MAGIC {
        return None;
    }
    if version != WRBI_V2_VERSION {
        return None;
    }
    if format != WRBI_V2_FORMAT_H264_ANNEX_B {
        return None;
    }
    if (flags & !WRBI_V2_FLAG_KEYFRAME) != 0 {
        return None;
    }
    if reserved != 0 {
        return None;
    }
    let width = u16::from_be_bytes([w0, w1]);
    let height = u16::from_be_bytes([h0, h1]);
    if width == 0 || height == 0 {
        return None;
    }
    let seq = u64::from_be_bytes([s0, s1, s2, s3, s4, s5, s6, s7]);
    let timestamp_ms = u32::from_be_bytes([t0, t1, t2, t3]);
    Some((
        WrbiV2Header {
            format,
            is_keyframe: (flags & WRBI_V2_FLAG_KEYFRAME) != 0,
            width,
            height,
            seq,
            timestamp_ms,
        },
        payload,
    ))
}

/// Parses H.264 Annex-B start codes (`00 00 01` and `00 00 00 01`) inside a single Access Unit
/// without decoding video pixels and returns `true` iff any NAL unit has `nal_unit_type == 5`
/// (IDR slice) or `nal_unit_type == 7` (SPS).
pub fn is_h264_keyframe_au(annex_b: &[u8]) -> bool {
    let mut i = 0usize;
    while let Some(rest) = annex_b.get(i..) {
        match rest {
            [0x00, 0x00, 0x00, 0x01, nal_byte, ..] => {
                if (nal_byte & 0x80) == 0 && matches!(nal_byte & 0x1F, 5 | 7) {
                    return true;
                }
                i += 5;
            }
            [0x00, 0x00, 0x01, nal_byte, ..] => {
                if (nal_byte & 0x80) == 0 && matches!(nal_byte & 0x1F, 5 | 7) {
                    return true;
                }
                i += 4;
            }
            [_, _, _, _, ..] => i += 1,
            _ => break,
        }
    }
    false
}

/// Image encoding format used for adaptive RBI screencast frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameFormat {
    #[default]
    Jpeg,
    Webp,
}

impl FrameFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Jpeg => "jpeg",
            Self::Webp => "webp",
        }
    }

    /// Returns the format string accepted by Chromium's `Page.startScreencast`.
    ///
    /// Chromium's `Page.startScreencast` only supports `"jpeg"` or `"png"` (never `"webp"`),
    /// so both variants request `"jpeg"` over CDP to prevent Chromium from silently emitting JPEG
    /// bytes under a mismatched label.
    pub const fn cdp_format(self) -> &'static str {
        match self {
            Self::Jpeg | Self::Webp => "jpeg",
        }
    }

    /// Detects the actual image format from raw encoded bytes via container magic bytes:
    /// - WebP: `RIFF` at `0..4` and `WEBP` at `8..12`
    /// - JPEG: `0xFF 0xD8 0xFF` at `0..3`
    ///
    /// Returns `None` if the bytes do not match a recognized magic header.
    pub fn detect_from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP".as_slice()) {
            Some(Self::Webp)
        } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
            Some(Self::Jpeg)
        } else {
            None
        }
    }

    /// Detects the actual image format from the leading bytes of a base64-encoded payload,
    /// decoding at most the first 16 base64 characters (12 raw bytes).
    pub fn detect_from_base64(data: &str) -> Option<Self> {
        let trimmed = data.trim_start();
        let prefix = if trimmed.len() >= 16 {
            trimmed.as_bytes().get(..16)?
        } else {
            trimmed.as_bytes()
        };
        let header = data_encoding::BASE64.decode(prefix).ok()?;
        Self::detect_from_bytes(&header)
    }
}

/// Data-transfer channel guarded by `RemoteBrowserTransferPolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferChannel {
    Download,
    Upload,
    Clipboard,
    Print,
}

impl TransferChannel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Download => "download",
            Self::Upload => "upload",
            Self::Clipboard => "clipboard",
            Self::Print => "print",
        }
    }
}

/// Mouse button identifiers forwarded to CDP `Input.dispatchMouseEvent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButtonKind {
    #[default]
    None,
    Left,
    Middle,
    Right,
    Back,
    Forward,
}

impl MouseButtonKind {
    pub const fn cdp_name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Left => "left",
            Self::Middle => "middle",
            Self::Right => "right",
            Self::Back => "back",
            Self::Forward => "forward",
        }
    }
}

/// Keyboard event types forwarded to CDP `Input.dispatchKeyEvent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyEventType {
    KeyDown,
    KeyUp,
    RawKeyDown,
    Char,
}

impl KeyEventType {
    pub const fn cdp_name(self) -> &'static str {
        match self {
            Self::KeyDown => "keyDown",
            Self::KeyUp => "keyUp",
            Self::RawKeyDown => "rawKeyDown",
            Self::Char => "char",
        }
    }
}

const fn default_click_count() -> u8 {
    1
}

/// Messages sent from the browser viewer to Warpgate over `/api/web-rbi/sessions/:id/stream`.
///
/// Strictly closed enum with `deny_unknown_fields`: NEVER exposes `Runtime.evaluate`, raw CDP
/// JSON-RPC passthrough, or arbitrary command execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RbiClientMessage {
    MouseMove {
        x: f64,
        y: f64,
        #[serde(default)]
        modifiers: u8,
    },
    MouseButton {
        x: f64,
        y: f64,
        button: MouseButtonKind,
        pressed: bool,
        #[serde(default = "default_click_count")]
        click_count: u8,
        #[serde(default)]
        modifiers: u8,
    },
    Wheel {
        x: f64,
        y: f64,
        delta_x: f64,
        delta_y: f64,
        #[serde(default)]
        modifiers: u8,
    },
    Key {
        event_type: KeyEventType,
        key: String,
        #[serde(default)]
        code: String,
        #[serde(default)]
        text: Option<String>,
        #[serde(default)]
        windows_virtual_key_code: Option<i32>,
        #[serde(default)]
        modifiers: u8,
    },
    Resize {
        width: u16,
        height: u16,
        #[serde(default)]
        device_pixel_ratio: Option<f32>,
    },
    ClipboardPaste {
        text: String,
    },
    Navigate {
        url: String,
    },
    GoBack,
    GoForward,
    Reload,
    Ping {
        #[serde(default)]
        ts: Option<u64>,
    },
    MediaCapabilities {
        h264_webcodecs: bool,
    },
    RequestKeyframe,
    CancelFileChooser {
        request_id: uuid::Uuid,
    },
    DismissDownload {
        transfer_id: uuid::Uuid,
    },
}

impl RbiClientMessage {
    /// Strictly parses an inbound WebSocket text message.
    ///
    /// Rejects unknown variants, unknown fields, and any raw CDP / `Runtime.evaluate` payload.
    pub fn parse(raw: &str) -> Result<Self, serde_json::Error> {
        let msg: Self = serde_json::from_str(raw)?;
        if matches!(
            msg,
            Self::GoBack | Self::GoForward | Self::Reload | Self::RequestKeyframe
        ) {
            // Serde's internally-tagged `deny_unknown_fields` does not reject extra fields on
            // unit variants, so explicitly require that only `"type"` is present.
            let obj: serde_json::Map<String, serde_json::Value> = serde_json::from_str(raw)?;
            if obj.len() != 1 {
                return Err(serde::de::Error::custom("unknown field on control message"));
            }
        }
        Ok(msg)
    }

    /// Returns `true` if this message represents real user activity that resets `idle_timeout`.
    ///
    /// Keepalive `Ping` and transport control messages (`MediaCapabilities`, `RequestKeyframe`,
    /// `CancelFileChooser`, `DismissDownload`) do NOT count as user activity.
    pub const fn is_user_activity(&self) -> bool {
        !matches!(
            self,
            Self::Ping { .. }
                | Self::MediaCapabilities { .. }
                | Self::RequestKeyframe
                | Self::CancelFileChooser { .. }
                | Self::DismissDownload { .. }
        )
    }
}

/// Messages sent from Warpgate to the browser viewer over `/api/web-rbi/sessions/:id/stream`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RbiServerMessage {
    Phase(SessionPhase),
    Frame {
        /// Base64-encoded compressed image payload (JPEG or WebP).
        data: String,
        width: u16,
        height: u16,
        seq: u64,
        format: FrameFormat,
    },
    /// WRBI v2 raw H.264 Annex-B Access Unit frame (always encoded as a 24-byte-header binary WS frame).
    H264Frame {
        data: Vec<u8>,
        width: u16,
        height: u16,
        seq: u64,
        timestamp_ms: u32,
        is_keyframe: bool,
    },
    ResizeAck {
        /// Clamped logical CSS viewport width (input coordinate space).
        width: u16,
        /// Clamped logical CSS viewport height (input coordinate space).
        height: u16,
        /// Physical encoded video/framebuffer width (`& !1`).
        stream_width: u16,
        /// Physical encoded video/framebuffer height (`& !1`).
        stream_height: u16,
        /// Applied CDP `deviceScaleFactor`.
        effective_dpr: f64,
    },
    TransferBlocked {
        channel: TransferChannel,
    },
    NavigationState {
        url: String,
        can_go_back: bool,
        can_go_forward: bool,
    },
    CursorChanged {
        cursor: String,
    },
    FileChooserRequested {
        request_id: uuid::Uuid,
        multiple: bool,
        accept: Vec<String>,
        max_file_size_bytes: u64,
        allowed_mime_types: Vec<String>,
    },
    DownloadReady {
        transfer_id: uuid::Uuid,
        filename: String,
        size_bytes: u64,
        mime_type: String,
        sha256: String,
    },
    FileTransferError {
        channel: TransferChannel,
        reason: String,
        filename: Option<String>,
    },
    TransferCapabilities {
        upload: bool,
        download: bool,
    },
    Pong {
        ts: u64,
        h264_active: bool,
        outbox_queued: u16,
    },
    Error {
        message: String,
    },
}

impl RbiServerMessage {
    /// Convenience constructor for a JPEG frame message.
    pub const fn frame(data: String, width: u16, height: u16, seq: u64) -> Self {
        Self::Frame {
            data,
            width,
            height,
            seq,
            format: FrameFormat::Jpeg,
        }
    }

    /// Convenience constructor for a frame with an explicit image format.
    pub const fn frame_with_format(
        data: String,
        width: u16,
        height: u16,
        seq: u64,
        format: FrameFormat,
    ) -> Self {
        Self::Frame {
            data,
            width,
            height,
            seq,
            format,
        }
    }

    /// Approximate payload memory footprint in bytes (used by the bounded frame queue).
    pub const fn payload_bytes(&self) -> usize {
        match self {
            Self::Frame { data, .. } => data.len(),
            Self::H264Frame { data, .. } => data.len(),
            Self::NavigationState { url, .. } => url.len(),
            Self::CursorChanged { cursor } => cursor.len(),
            Self::FileChooserRequested { .. }
            | Self::DownloadReady { .. }
            | Self::FileTransferError { .. }
            | Self::TransferCapabilities { .. }
            | Self::Pong { .. } => 0,
            Self::Error { message } => message.len(),
            Self::Phase(_) | Self::ResizeAck { .. } | Self::TransferBlocked { .. } => 0,
        }
    }

    /// Encodes a `Frame` (WRBI v1, 18-byte header) or `H264Frame` (WRBI v2, 24-byte header)
    /// message into a compact binary WebSocket frame:
    ///
    /// - **WRBI v1** (`Frame`):
    ///   - `0..4`: `b"WRBI"` magic
    ///   - `4`: `1u8` protocol version
    ///   - `5`: format (`0` = JPEG, `1` = WebP)
    ///   - `6..8`: `width` (`u16` BE)
    ///   - `8..10`: `height` (`u16` BE)
    ///   - `10..18`: `seq` (`u64` BE)
    ///   - `18..`: raw image payload bytes
    ///
    /// - **WRBI v2** (`H264Frame`):
    ///   - `0..4`: `b"WRBI"` magic
    ///   - `4`: `2u8` protocol version
    ///   - `5`: format (`2` = H.264 Annex-B)
    ///   - `6`: flags (`bit 0` = `is_keyframe`)
    ///   - `7`: reserved (`0`)
    ///   - `8..10`: `width` (`u16` BE)
    ///   - `10..12`: `height` (`u16` BE)
    ///   - `12..20`: `seq` (`u64` BE)
    ///   - `20..24`: `timestamp_ms` (`u32` BE)
    ///   - `24..`: raw H.264 Annex-B Access Unit bytes
    ///
    /// Returns `None` for non-frame variants or if base64 decoding fails.
    pub fn to_binary_frame(&self) -> Option<Vec<u8>> {
        match self {
            Self::Frame {
                data,
                width,
                height,
                seq,
                format,
            } => {
                let raw = data_encoding::BASE64.decode(data.as_bytes()).ok()?;
                let effective_format = FrameFormat::detect_from_bytes(&raw).unwrap_or(*format);
                let format_byte = match effective_format {
                    FrameFormat::Jpeg => 0u8,
                    FrameFormat::Webp => 1u8,
                };

                let mut buf = Vec::with_capacity(18 + raw.len());
                buf.extend_from_slice(WRBI_MAGIC);
                buf.push(1u8);
                buf.push(format_byte);
                buf.extend_from_slice(&width.to_be_bytes());
                buf.extend_from_slice(&height.to_be_bytes());
                buf.extend_from_slice(&seq.to_be_bytes());
                buf.extend_from_slice(&raw);
                Some(buf)
            }
            Self::H264Frame {
                data,
                width,
                height,
                seq,
                timestamp_ms,
                is_keyframe,
            } => Some(encode_wrbi_v2_h264_frame(
                data,
                *width,
                *height,
                *seq,
                *timestamp_ms,
                *is_keyframe,
            )),
            _ => None,
        }
    }

    /// Encodes this message as a JSON WebSocket text payload.
    pub fn to_json_string(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            r#"{"type":"error","message":"failed to serialize server message"}"#.to_owned()
        })
    }
}

impl From<SessionPhase> for RbiServerMessage {
    fn from(phase: SessionPhase) -> Self {
        Self::Phase(phase)
    }
}

impl Sheddable for RbiServerMessage {
    /// `Frame` and `CursorChanged` messages may be shed under slow-client backpressure so
    /// high-frequency visual/pointer updates cannot grow the outbox unboundedly.
    ///
    /// Structural/control messages (`Phase`, `ResizeAck`, `TransferBlocked`, `NavigationState`,
    /// `TransferCapabilities`, `Error`) must NEVER be dropped so client state and security
    /// notifications remain accurate.
    fn is_droppable(&self) -> bool {
        matches!(
            self,
            Self::Frame { .. } | Self::H264Frame { .. } | Self::CursorChanged { .. }
        )
    }

    fn droppable_bytes(&self) -> usize {
        if self.is_droppable() {
            self.payload_bytes()
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrbi_v2_header_encodes_and_decodes_exact_wire_layout() {
        let au = vec![
            0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xE0, 0x1F, 0x00, 0x00, 0x00, 0x01, 0x65, 0x88,
        ];
        let encoded =
            encode_wrbi_v2_h264_frame(&au, 1920, 1080, 0x0102_0304_0506_0708, 0x1122_3344, true);

        assert_eq!(encoded.len(), WRBI_V2_HEADER_LEN + au.len());
        assert_eq!(&encoded[0..4], b"WRBI");
        assert_eq!(encoded[4], 2);
        assert_eq!(encoded[5], 2);
        assert_eq!(encoded[6], 0x01);
        assert_eq!(encoded[7], 0x00);
        assert_eq!(&encoded[8..10], &1920u16.to_be_bytes());
        assert_eq!(&encoded[10..12], &1080u16.to_be_bytes());
        assert_eq!(&encoded[12..20], &0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(&encoded[20..24], &0x1122_3344u32.to_be_bytes());
        assert_eq!(&encoded[24..], au.as_slice());

        let (hdr, payload) = decode_wrbi_v2_header(&encoded).expect("valid WRBI v2 frame");
        assert_eq!(
            hdr,
            WrbiV2Header {
                format: WRBI_V2_FORMAT_H264_ANNEX_B,
                is_keyframe: true,
                width: 1920,
                height: 1080,
                seq: 0x0102_0304_0506_0708,
                timestamp_ms: 0x1122_3344,
            }
        );
        assert_eq!(payload, au.as_slice());

        // Non-keyframe via RbiServerMessage::H264Frame
        let delta_au = vec![0x00, 0x00, 0x01, 0x41, 0x9A, 0x01];
        let msg = RbiServerMessage::H264Frame {
            data: delta_au.clone(),
            width: 1280,
            height: 720,
            seq: 99,
            timestamp_ms: 500,
            is_keyframe: false,
        };
        assert!(msg.is_droppable());
        assert_eq!(msg.droppable_bytes(), delta_au.len());
        let bin = msg.to_binary_frame().expect("H264Frame encodes to binary");
        let (hdr2, payload2) = decode_wrbi_v2_header(&bin).expect("valid WRBI v2 delta");
        assert!(!hdr2.is_keyframe);
        assert_eq!(hdr2.width, 1280);
        assert_eq!(hdr2.height, 720);
        assert_eq!(hdr2.seq, 99);
        assert_eq!(hdr2.timestamp_ms, 500);
        assert_eq!(payload2, delta_au.as_slice());

        // Reject malformed headers: truncated, bad magic, bad version, bad format, non-zero reserved/flags, zero dims
        assert!(decode_wrbi_v2_header(&encoded[..23]).is_none());
        let mut bad = encoded.clone();
        bad[0] = b'X';
        assert!(decode_wrbi_v2_header(&bad).is_none());
        let mut bad_ver = encoded.clone();
        bad_ver[4] = 1;
        assert!(decode_wrbi_v2_header(&bad_ver).is_none());
        let mut bad_fmt = encoded.clone();
        bad_fmt[5] = 0;
        assert!(decode_wrbi_v2_header(&bad_fmt).is_none());
        let mut bad_flags = encoded.clone();
        bad_flags[6] = 0x02;
        assert!(decode_wrbi_v2_header(&bad_flags).is_none());
        let mut bad_res = encoded.clone();
        bad_res[7] = 1;
        assert!(decode_wrbi_v2_header(&bad_res).is_none());
        let mut zero_w = encoded;
        zero_w[8] = 0;
        zero_w[9] = 0;
        assert!(decode_wrbi_v2_header(&zero_w).is_none());
    }

    #[test]
    fn is_h264_keyframe_au_detects_idr_and_sps_with_3_and_4_byte_start_codes() {
        // 4-byte start code IDR (nal_unit_type = 5 -> 0x65)
        assert!(is_h264_keyframe_au(&[0x00, 0x00, 0x00, 0x01, 0x65, 0x88]));
        // 3-byte start code IDR (nal_unit_type = 5 -> 0x25)
        assert!(is_h264_keyframe_au(&[0x00, 0x00, 0x01, 0x25, 0x88]));
        // 4-byte start code SPS (nal_unit_type = 7 -> 0x67)
        assert!(is_h264_keyframe_au(&[
            0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xE0, 0x1F
        ]));
        // AUD + PPS + IDR (mixed 4-byte and 3-byte start codes)
        assert!(is_h264_keyframe_au(&[
            0x00, 0x00, 0x00, 0x01, 0x09, 0x10, // AUD (type 9)
            0x00, 0x00, 0x01, 0x68, 0xCE, 0x3C, // PPS (type 8)
            0x00, 0x00, 0x01, 0x65, 0x88, // IDR (type 5)
        ]));

        // Non-IDR P-slice (type 1 -> 0x41)
        assert!(!is_h264_keyframe_au(&[
            0x00, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x22
        ]));
        assert!(!is_h264_keyframe_au(&[0x00, 0x00, 0x01, 0x41, 0x9A, 0x22]));
        // SEI + PPS + non-IDR slice
        assert!(!is_h264_keyframe_au(&[
            0x00, 0x00, 0x00, 0x01, 0x06, 0x05, 0x01, // SEI (type 6)
            0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, // PPS (type 8)
            0x00, 0x00, 0x00, 0x01, 0x41, 0x9A, // non-IDR (type 1)
        ]));
        // Forbidden zero bit set (0x85 = 0x80 | 5) must NOT be treated as valid IDR
        assert!(!is_h264_keyframe_au(&[0x00, 0x00, 0x00, 0x01, 0x85, 0x00]));
        // Empty or truncated start codes
        assert!(!is_h264_keyframe_au(&[]));
        assert!(!is_h264_keyframe_au(&[0x00, 0x00, 0x01]));
        assert!(!is_h264_keyframe_au(&[0x00, 0x00, 0x00, 0x01]));
    }

    #[test]
    fn client_message_parses_media_capabilities_and_request_keyframe_strictly() {
        let cap_true =
            RbiClientMessage::parse(r#"{"type":"media_capabilities","h264_webcodecs":true}"#)
                .expect("valid media_capabilities true");
        assert_eq!(
            cap_true,
            RbiClientMessage::MediaCapabilities {
                h264_webcodecs: true
            }
        );
        assert!(!cap_true.is_user_activity());

        let cap_false =
            RbiClientMessage::parse(r#"{"type":"media_capabilities","h264_webcodecs":false}"#)
                .expect("valid media_capabilities false");
        assert_eq!(
            cap_false,
            RbiClientMessage::MediaCapabilities {
                h264_webcodecs: false
            }
        );

        let req_kf = RbiClientMessage::parse(r#"{"type":"request_keyframe"}"#)
            .expect("valid request_keyframe");
        assert_eq!(req_kf, RbiClientMessage::RequestKeyframe);
        assert!(!req_kf.is_user_activity());

        // Closed protocol invariants: reject missing fields and unknown fields on both variants.
        assert!(RbiClientMessage::parse(r#"{"type":"media_capabilities"}"#).is_err());
        assert!(
            RbiClientMessage::parse(
                r#"{"type":"media_capabilities","h264_webcodecs":true,"codec":"av1"}"#
            )
            .is_err()
        );
        assert!(RbiClientMessage::parse(r#"{"type":"request_keyframe","force":true}"#).is_err());
    }

    #[test]
    fn server_message_transfer_capabilities_serializes_and_is_non_droppable() {
        let msg = RbiServerMessage::TransferCapabilities {
            upload: true,
            download: false,
        };
        assert_eq!(
            msg.to_json_string(),
            r#"{"type":"transfer_capabilities","upload":true,"download":false}"#
        );
        assert!(!msg.is_droppable());
        assert!(msg.to_binary_frame().is_none());
        assert_eq!(msg.payload_bytes(), 0);
    }

    #[test]
    fn server_message_pong_serializes_and_is_non_droppable() {
        let msg = RbiServerMessage::Pong {
            ts: 123_456_789,
            h264_active: true,
            outbox_queued: 3,
        };
        assert_eq!(
            msg.to_json_string(),
            r#"{"type":"pong","ts":123456789,"h264_active":true,"outbox_queued":3}"#
        );
        assert!(!msg.is_droppable());
        assert!(msg.to_binary_frame().is_none());
        assert_eq!(msg.payload_bytes(), 0);
    }

    #[test]
    fn nt_res_09_resize_wire_backward_compatibility_and_deny_unknown_fields() {
        let legacy = RbiClientMessage::parse(r#"{"type":"resize","width":1280,"height":720}"#)
            .expect("legacy resize without device_pixel_ratio must parse");
        assert_eq!(
            legacy,
            RbiClientMessage::Resize {
                width: 1280,
                height: 720,
                device_pixel_ratio: None,
            }
        );
        assert!(legacy.is_user_activity());

        let hidpi = RbiClientMessage::parse(
            r#"{"type":"resize","width":1280,"height":720,"device_pixel_ratio":1.5}"#,
        )
        .expect("resize with device_pixel_ratio must parse");
        assert_eq!(
            hidpi,
            RbiClientMessage::Resize {
                width: 1280,
                height: 720,
                device_pixel_ratio: Some(1.5),
            }
        );

        // Fail-closed on unknown fields.
        assert!(
            RbiClientMessage::parse(
                r#"{"type":"resize","width":1280,"height":720,"raw_cdp":"Runtime.evaluate"}"#
            )
            .is_err()
        );
        assert!(
            RbiClientMessage::parse(
                r#"{"type":"resize","width":1280,"height":720,"device_pixel_ratio":1.5,"extra":1}"#
            )
            .is_err()
        );

        let ack = RbiServerMessage::ResizeAck {
            width: 1280,
            height: 720,
            stream_width: 1920,
            stream_height: 1080,
            effective_dpr: 1.5,
        };
        assert_eq!(
            ack.to_json_string(),
            r#"{"type":"resize_ack","width":1280,"height":720,"stream_width":1920,"stream_height":1080,"effective_dpr":1.5}"#
        );
        assert!(!ack.is_droppable());
        assert!(ack.to_binary_frame().is_none());
    }
}
