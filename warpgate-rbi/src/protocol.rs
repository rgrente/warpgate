use serde::{Deserialize, Serialize};
use warpgate_web_clients_common::{SessionPhase, Sheddable};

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
}

impl RbiClientMessage {
    /// Strictly parses an inbound WebSocket text message.
    ///
    /// Rejects unknown variants, unknown fields, and any raw CDP / `Runtime.evaluate` payload.
    pub fn parse(raw: &str) -> Result<Self, serde_json::Error> {
        let msg: Self = serde_json::from_str(raw)?;
        if matches!(msg, Self::GoBack | Self::GoForward | Self::Reload) {
            // Serde's internally-tagged `deny_unknown_fields` does not reject extra fields on
            // unit variants, so explicitly require that only `"type"` is present.
            let obj: serde_json::Map<String, serde_json::Value> = serde_json::from_str(raw)?;
            if obj.len() != 1 {
                return Err(serde::de::Error::custom(
                    "unknown field on navigation control message",
                ));
            }
        }
        Ok(msg)
    }

    /// Returns `true` if this message represents real user activity that resets `idle_timeout`.
    ///
    /// Keepalive `Ping` messages do NOT count as user activity.
    pub const fn is_user_activity(&self) -> bool {
        !matches!(self, Self::Ping { .. })
    }
}

/// Messages sent from Warpgate to the browser viewer over `/api/web-rbi/sessions/:id/stream`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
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
    ResizeAck {
        width: u16,
        height: u16,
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
            Self::NavigationState { url, .. } => url.len(),
            Self::CursorChanged { cursor } => cursor.len(),
            Self::Error { message } => message.len(),
            Self::Phase(_) | Self::ResizeAck { .. } | Self::TransferBlocked { .. } => 0,
        }
    }

    /// Encodes a `Frame` message into a compact binary WebSocket frame with an 18-byte big-endian
    /// header followed by raw decoded image bytes:
    /// - `0..4`: `b"WRBI"` magic
    /// - `4`: `1u8` protocol version
    /// - `5`: format (`0` = JPEG, `1` = WebP)
    /// - `6..8`: `width` (`u16` BE)
    /// - `8..10`: `height` (`u16` BE)
    /// - `10..18`: `seq` (`u64` BE)
    /// - `18..`: raw image payload bytes
    ///
    /// Returns `None` for non-`Frame` variants or if base64 decoding fails.
    pub fn to_binary_frame(&self) -> Option<Vec<u8>> {
        let Self::Frame {
            data,
            width,
            height,
            seq,
            format,
        } = self
        else {
            return None;
        };

        let raw = data_encoding::BASE64.decode(data.as_bytes()).ok()?;
        let effective_format = FrameFormat::detect_from_bytes(&raw).unwrap_or(*format);
        let format_byte = match effective_format {
            FrameFormat::Jpeg => 0u8,
            FrameFormat::Webp => 1u8,
        };

        let mut buf = Vec::with_capacity(18 + raw.len());
        buf.extend_from_slice(b"WRBI");
        buf.push(1u8);
        buf.push(format_byte);
        buf.extend_from_slice(&width.to_be_bytes());
        buf.extend_from_slice(&height.to_be_bytes());
        buf.extend_from_slice(&seq.to_be_bytes());
        buf.extend_from_slice(&raw);
        Some(buf)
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
    /// `Error`) must NEVER be dropped so client state and security notifications remain accurate.
    fn is_droppable(&self) -> bool {
        matches!(self, Self::Frame { .. } | Self::CursorChanged { .. })
    }

    fn droppable_bytes(&self) -> usize {
        if self.is_droppable() {
            self.payload_bytes()
        } else {
            0
        }
    }
}
