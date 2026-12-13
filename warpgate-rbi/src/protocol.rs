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
    /// Chromium's screencast endpoint accepts `"jpeg"` (or `"png"`); `"webp"` is advertised on
    /// our wire format when supported by the encoder/transport, and falls back to `"jpeg"` if
    /// Chromium requires JPEG encoding.
    pub const fn cdp_format(self) -> &'static str {
        match self {
            Self::Jpeg => "jpeg",
            Self::Webp => "webp",
        }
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
