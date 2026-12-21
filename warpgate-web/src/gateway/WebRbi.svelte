<script lang="ts">
    import {
        faArrowLeft,
        faArrowRight,
        faCompress,
        faDownload,
        faExpand,
        faRotateRight,
        faShieldHalved,
        faTimes,
        faUpload,
        faWarning,
    } from '@fortawesome/free-solid-svg-icons'
    import { Alert, Button } from '@sveltestrap/sveltestrap'
    import { stringifyError } from 'common/errors'
    import { handleReauthError } from 'common/reauth'
    import WebClientStatus from 'common/WebClientStatus.svelte'
    import { debounceTime, distinctUntilChanged, Subject } from 'rxjs'
    import { onDestroy, onMount } from 'svelte'
    import Fa from 'svelte-fa'
    import { loadTheme } from 'theme'
    import { api, ResponseError, type WebClientSessionInfo } from './lib/api'
    import {
        ReconnectingWebSocket,
        SocketState,
    } from './lib/ReconnectingWebSocket.svelte'
    import type { SessionPhase } from './lib/webClientSession'

    interface Props {
        params: { sessionId?: string; targetId?: string }
    }
    let { params }: Props = $props()

    type TransferChannel = 'download' | 'upload' | 'clipboard' | 'print'

    type RbiServerMessage =
        | ({ type: 'phase' } & SessionPhase)
        | {
              type: 'frame'
              data: string
              width: number
              height: number
              seq: number
              format?: 'jpeg' | 'webp'
          }
        | {
              type: 'resize_ack'
              width: number
              height: number
              stream_width?: number
              stream_height?: number
              effective_dpr?: number
          }
        | { type: 'transfer_blocked'; channel: TransferChannel }
        | {
              type: 'navigation_state'
              url: string
              can_go_back: boolean
              can_go_forward: boolean
          }
        | { type: 'cursor_changed'; cursor: string }
        | {
              type: 'file_chooser_requested'
              request_id: string
              multiple: boolean
              accept: string[]
              max_file_size_bytes: number
              allowed_mime_types: string[]
          }
        | {
              type: 'download_ready'
              transfer_id: string
              filename: string
              size_bytes: number
              mime_type: string
              sha256: string
          }
        | {
              type: 'file_transfer_error'
              channel: TransferChannel
              reason: string
              filename?: string | null
          }
        | {
              type: 'transfer_capabilities'
              upload: boolean
              download: boolean
          }
        | {
              type: 'pong'
              ts: number
              h264_active: boolean
              outbox_queued: number
          }
        | { type: 'error'; message: string }

    interface FileChooserRequest {
        request_id: string
        multiple: boolean
        accept: string[]
        max_file_size_bytes: number
        allowed_mime_types: string[]
    }

    interface ReadyDownload {
        transfer_id: string
        filename: string
        size_bytes: number
        mime_type: string
        sha256: string
    }

    interface TransferToast {
        id: number
        channel: TransferChannel
        text: string
    }

    interface ErrorToast {
        id: number
        text: string
    }

    // svelte-ignore state_referenced_locally
    let sessionId = $state(params.sessionId)

    let rootElement: HTMLDivElement | undefined = $state()
    let viewportArea: HTMLDivElement | undefined = $state()
    let canvas: HTMLCanvasElement | undefined = $state()
    let urlInputElement: HTMLInputElement | undefined = $state()
    let ctx: CanvasRenderingContext2D | null = null

    let painted = $state(false)
    let isFullscreen = $state(false)
    let phase = $state<SessionPhase | null>(null)
    let notice: string | null = $state(null)
    let sessionNotFound = $state(false)
    let opening = $state(false)
    let sessionInfo = $state<WebClientSessionInfo | null>(null)
    let viewportCssWidth = $state(1280)
    let viewportCssHeight = $state(720)
    let streamWidth = $state(1280)
    let streamHeight = $state(720)
    let effectiveDpr = $state(1)
    let currentUrl = $state('')
    let urlInput = $state('')
    let urlInputFocused = $state(false)
    let canGoBack = $state(false)
    let canGoForward = $state(false)
    let remoteCursor = $state('default')
    let transferToast: TransferToast | null = $state(null)
    let toastTimer: ReturnType<typeof setTimeout> | null = null
    let errorToast: ErrorToast | null = $state(null)
    let errorToastTimer: ReturnType<typeof setTimeout> | null = null
    let activeFileChooser: FileChooserRequest | null = $state(null)
    let uploadInProgress = $state(false)
    let uploadError: string | null = $state(null)
    let uploadFileInput: HTMLInputElement | undefined = $state()
    let readyDownloads: ReadyDownload[] = $state([])
    let downloadTrayOpen = $state(false)
    let transferUploadEnabled = $state(false)
    let transferDownloadEnabled = $state(false)
    let nextToastId = 1
    const suppressedKeys = new Set<string>()

    let ws = $state<ReconnectingWebSocket | undefined>()
    let latestFrame: {
        rawBytes?: Uint8Array<ArrayBuffer>
        data?: string
        width: number
        height: number
        format: 'jpeg' | 'webp'
        seq: number
    } | null = null
    let renderingFrame = false
    let pendingPointer: { x: number; y: number; modifiers: number } | null =
        null
    let pendingWheel: {
        x: number
        y: number
        delta_x: number
        delta_y: number
        modifiers: number
    } | null = null
    let rafHandle: number | null = null
    let pingTimer: ReturnType<typeof setInterval> | null = null
    const MAX_CONSECUTIVE_DECODER_ERRORS = 3
    const MAX_DECODE_QUEUE_SIZE = 16
    const FALLBACK_AVC_CODEC = 'avc1.42E01F'
    const MAX_DECODE_SUBMIT_QUEUE = 64
    const MAX_INPUT_TO_PHOTON_SAMPLES = 60
    const INPUT_PROBE_EXPIRY_MS = 2000
    const rbiDebugEnabled =
        typeof window !== 'undefined' &&
        new URLSearchParams(window.location.search).get('rbi_debug') === '1'
    let hasConnectedOnce = false
    let h264WebCodecsSupported = false
    let h264ProbeResolved = false
    let h264FallbackTriggered = false
    let consecutiveDecoderErrors = 0
    let videoDecoder: VideoDecoder | null = null
    let decoderWidth = 0
    let decoderHeight = 0
    let decoderCodec = ''
    let awaitingH264Keyframe = true
    let pendingVideoFrame: VideoFrame | null = null
    let pendingVideoFrameDelta = false
    let clientSupersededDrops = 0
    const decodeSubmitQueue: { submittedAt: number; isVisualDelta: boolean }[] =
        []
    const paintTimestamps: number[] = []
    const inputToPhotonSamples: number[] = []
    let pendingInputProbeTs: number | null = null
    let lastDecodeMs = 0
    let wsRttMs: number | null = null
    let serverH264Active: boolean | null = null
    let serverOutboxQueued: number | null = null
    let hudTransport: 'h264' | 'v1' | 'none' = 'none'
    let hudWidth = 0
    let hudHeight = 0
    let lastHudUpdateAt = 0
    let hudTimer: ReturnType<typeof setInterval> | null = null
    let debugHudText = $state('')

    const connected = $derived(
        phase?.phase === 'connected' && ws?.state === SocketState.Connected,
    )
    const isClosedOrRevoked = $derived(
        sessionNotFound || phase?.phase === 'closed',
    )
    const fileTransferHint = $derived.by(() => {
        if (!connected) {
            return null
        }
        if (transferUploadEnabled && transferDownloadEnabled) {
            return {
                label: 'Transfer SAS',
                tooltip:
                    'Controlled SAS file transfer is active: click a file input (<input type="file">) in the page to upload, or start a download to retrieve it from the downloads tray.',
            }
        }
        if (transferUploadEnabled) {
            return {
                label: 'Upload SAS',
                tooltip:
                    'Controlled SAS file upload is active: click a file input (<input type="file">) in the page to open the upload dialog.',
            }
        }
        if (transferDownloadEnabled) {
            return {
                label: 'Download SAS',
                tooltip:
                    'Controlled SAS file download is active: start a download in the page to inspect and retrieve it from the downloads tray.',
            }
        }
        return null
    })

    function send(msg: unknown) {
        if (!connected) {
            return
        }
        ws?.send(JSON.stringify(msg))
    }

    function transferBlockedLabel(channel: TransferChannel): string {
        switch (channel) {
            case 'download':
                return 'File download blocked by session transfer policy.'
            case 'upload':
                return 'File upload blocked by session transfer policy.'
            case 'clipboard':
                return 'Clipboard access blocked by session transfer policy.'
            case 'print':
                return 'Printing blocked by session transfer policy.'
        }
    }

    function showTransferBlockedToast(channel: TransferChannel) {
        if (toastTimer) {
            clearTimeout(toastTimer)
        }
        transferToast = {
            id: nextToastId++,
            channel,
            text: transferBlockedLabel(channel),
        }
        toastTimer = setTimeout(() => {
            transferToast = null
            toastTimer = null
        }, 4500)
    }

    function dismissToast() {
        if (toastTimer) {
            clearTimeout(toastTimer)
            toastTimer = null
        }
        transferToast = null
    }

    function showErrorToast(message: string) {
        if (errorToastTimer) {
            clearTimeout(errorToastTimer)
        }
        errorToast = {
            id: nextToastId++,
            text: message,
        }
        errorToastTimer = setTimeout(() => {
            errorToast = null
            errorToastTimer = null
        }, 6000)
    }

    function dismissErrorToast() {
        if (errorToastTimer) {
            clearTimeout(errorToastTimer)
            errorToastTimer = null
        }
        errorToast = null
    }

    function formatBytes(bytes: number): string {
        if (bytes < 1024) return `${bytes} B`
        if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`
        if (bytes < 1024 * 1024 * 1024)
            return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`
        return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`
    }

    function cancelFileChooser() {
        if (activeFileChooser) {
            send({
                type: 'cancel_file_chooser',
                request_id: activeFileChooser.request_id,
            })
        }
        activeFileChooser = null
        uploadError = null
        uploadInProgress = false
        canvas?.focus()
    }

    async function handleUploadSelected() {
        if (
            !activeFileChooser ||
            !sessionId ||
            !uploadFileInput?.files?.length
        ) {
            return
        }
        const file = uploadFileInput.files[0]
        if (!file) {
            return
        }
        if (file.size > activeFileChooser.max_file_size_bytes) {
            uploadError = `File exceeds maximum allowed size (${formatBytes(activeFileChooser.max_file_size_bytes)}).`
            return
        }
        uploadInProgress = true
        uploadError = null
        try {
            const url = `/@warpgate/api/web-rbi/sessions/${encodeURIComponent(sessionId)}/transfers/upload?request_id=${encodeURIComponent(activeFileChooser.request_id)}`
            const resp = await fetch(url, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/octet-stream',
                    'X-Filename': file.name,
                },
                body: file,
                credentials: 'same-origin',
            })
            if (!resp.ok) {
                let message = `Upload failed (HTTP ${resp.status})`
                try {
                    const body = (await resp.json()) as {
                        message?: string
                        reason?: string
                    }
                    if (body.message) {
                        message = body.message
                    } else if (body.reason) {
                        message = `Upload rejected: ${body.reason}`
                    }
                } catch {
                    // keep fallback status message
                }
                uploadError = message
                return
            }
            activeFileChooser = null
            uploadError = null
            canvas?.focus()
        } catch (err) {
            uploadError =
                err instanceof Error ? err.message : 'Upload request failed'
        } finally {
            uploadInProgress = false
        }
    }

    function downloadTransferUrl(transferId: string): string {
        return `/@warpgate/api/web-rbi/sessions/${encodeURIComponent(sessionId ?? '')}/transfers/${encodeURIComponent(transferId)}`
    }

    function markDownloadConsumed(transferId: string) {
        readyDownloads = readyDownloads.filter(
            d => d.transfer_id !== transferId,
        )
        if (readyDownloads.length === 0) {
            downloadTrayOpen = false
        }
    }

    function dismissDownload(transferId: string) {
        send({ type: 'dismiss_download', transfer_id: transferId })
        markDownloadConsumed(transferId)
    }

    function currentDevicePixelRatio(): number {
        const raw = typeof window !== 'undefined' ? window.devicePixelRatio : 1
        if (!Number.isFinite(raw) || raw <= 1) {
            return 1
        }
        return Math.min(2, Math.round(raw * 20) / 20)
    }

    function viewportSize(): ViewportSize | null {
        const rawW = Math.floor(viewportArea?.clientWidth ?? window.innerWidth)
        const rawH = Math.floor(
            viewportArea?.clientHeight ?? window.innerHeight,
        )
        if (rawW < 1 || rawH < 1) {
            return null
        }
        return {
            width: Math.max(320, rawW),
            height: Math.max(240, rawH),
            devicePixelRatio: currentDevicePixelRatio(),
        }
    }

    function hex2(byte: number): string {
        return (byte & 0xff).toString(16).padStart(2, '0')
    }

    function extractAvcCodecFromAnnexB(annexB: Uint8Array): string {
        let i = 0
        const len = annexB.length
        while (i + 3 < len) {
            let nalStart = -1
            if (annexB[i] === 0 && annexB[i + 1] === 0 && annexB[i + 2] === 1) {
                nalStart = i + 3
            } else if (
                i + 4 < len &&
                annexB[i] === 0 &&
                annexB[i + 1] === 0 &&
                annexB[i + 2] === 0 &&
                annexB[i + 3] === 1
            ) {
                nalStart = i + 4
            }
            if (nalStart >= 0) {
                if (nalStart + 3 < len) {
                    const nalHeader = annexB[nalStart] ?? 0
                    if ((nalHeader & 0x80) === 0 && (nalHeader & 0x1f) === 7) {
                        const profileIdc = annexB[nalStart + 1] ?? 0
                        const constraintFlags = annexB[nalStart + 2] ?? 0
                        const levelIdc = annexB[nalStart + 3] ?? 0
                        return `avc1.${hex2(profileIdc)}${hex2(constraintFlags)}${hex2(levelIdc)}`
                    }
                }
                i = nalStart
            } else {
                i += 1
            }
        }
        return FALLBACK_AVC_CODEC
    }

    function quantileMs(samples: number[], q: number): number | null {
        if (samples.length === 0) {
            return null
        }
        const sorted = [...samples].sort((a, b) => a - b)
        const idx = Math.min(
            sorted.length - 1,
            Math.max(0, Math.floor((sorted.length - 1) * q)),
        )
        return sorted[idx] ?? null
    }

    function computeHudFps(now: number): number {
        const cutoff = now - 2000
        while (
            paintTimestamps.length > 0 &&
            (paintTimestamps[0] ?? 0) < cutoff
        ) {
            paintTimestamps.shift()
        }
        if (paintTimestamps.length < 2) {
            return 0
        }
        const first = paintTimestamps[0] ?? now
        const last = paintTimestamps[paintTimestamps.length - 1] ?? now
        const spanSec = (last - first) / 1000
        if (spanSec <= 0 || now - last > 1500) {
            return 0
        }
        return (paintTimestamps.length - 1) / spanSec
    }

    function refreshDebugHud(force = false) {
        if (!rbiDebugEnabled) {
            return
        }
        const now = performance.now()
        if (!force && now - lastHudUpdateAt < 200) {
            return
        }
        lastHudUpdateAt = now
        const fps = computeHudFps(now)
        const isH264 =
            hudTransport === 'h264' ||
            (hudTransport === 'none' && serverH264Active === true)
        const dprSuffix =
            effectiveDpr > 1.001 ? `, dpr ${effectiveDpr.toFixed(2)}` : ''
        const modeLabel = isH264
            ? `WRBI v2 H.264 ${hudWidth || streamWidth}×${hudHeight || streamHeight} (${decoderCodec || FALLBACK_AVC_CODEC}${dprSuffix})`
            : hudTransport === 'v1'
              ? `WRBI v1 ${hudWidth || streamWidth}×${hudHeight || streamHeight}${dprSuffix}`
              : `WRBI init ${viewportCssWidth}×${viewportCssHeight}${dprSuffix}`
        const rttLabel = wsRttMs !== null ? `${wsRttMs.toFixed(1)} ms` : '—'
        const qDepth = videoDecoder?.decodeQueueSize ?? 0
        const outboxSuffix =
            serverOutboxQueued !== null ? `, srv_q=${serverOutboxQueued}` : ''
        const p50 = quantileMs(inputToPhotonSamples, 0.5)
        const p95 = quantileMs(inputToPhotonSamples, 0.95)
        const i2pLabel =
            p50 !== null && p95 !== null
                ? `p50 ${Math.round(p50)} ms / p95 ${Math.round(p95)} ms`
                : 'p50 — / p95 —'
        debugHudText = `${modeLabel} @ ${fps.toFixed(1)} fps | RTT ${rttLabel} | Decode ${lastDecodeMs.toFixed(1)} ms (q=${qDepth}${outboxSuffix}) | Input→Photon ${i2pLabel} | Drops ${clientSupersededDrops}`
    }

    function recordInputProbe() {
        if (!rbiDebugEnabled) {
            return
        }
        const now = performance.now()
        if (
            pendingInputProbeTs === null ||
            now - pendingInputProbeTs > INPUT_PROBE_EXPIRY_MS
        ) {
            pendingInputProbeTs = now
        }
    }

    function recordPaintedFrame(
        transport: 'h264' | 'v1',
        width: number,
        height: number,
        isVisualDelta: boolean,
    ) {
        if (!rbiDebugEnabled) {
            return
        }
        const now = performance.now()
        hudTransport = transport
        hudWidth = width
        hudHeight = height
        paintTimestamps.push(now)
        if (paintTimestamps.length > 360) {
            paintTimestamps.shift()
        }
        if (pendingInputProbeTs !== null) {
            const elapsed = now - pendingInputProbeTs
            if (elapsed > INPUT_PROBE_EXPIRY_MS) {
                pendingInputProbeTs = null
            } else if (isVisualDelta) {
                inputToPhotonSamples.push(Math.max(0, elapsed))
                if (inputToPhotonSamples.length > MAX_INPUT_TO_PHOTON_SAMPLES) {
                    inputToPhotonSamples.shift()
                }
                pendingInputProbeTs = null
            }
        }
        refreshDebugHud()
    }

    interface ViewportSize {
        width: number
        height: number
        devicePixelRatio: number
    }

    const resizeRequests = new Subject<ViewportSize>()

    function sendResize(size: ViewportSize) {
        send({
            type: 'resize',
            width: size.width,
            height: size.height,
            device_pixel_ratio: size.devicePixelRatio,
        })
    }

    const resizeSubscription = resizeRequests
        .pipe(
            debounceTime(250),
            distinctUntilChanged(
                (a, b) =>
                    a.width === b.width &&
                    a.height === b.height &&
                    a.devicePixelRatio === b.devicePixelRatio,
            ),
        )
        .subscribe(sendResize)

    async function probeH264WebCodecs(): Promise<boolean> {
        if (typeof VideoDecoder === 'undefined' || !window.isSecureContext) {
            return false
        }
        try {
            const support = await VideoDecoder.isConfigSupported({
                codec: 'avc1.42E01F',
            })
            return support.supported === true
        } catch {
            return false
        }
    }

    function closeVideoDecoder() {
        if (pendingVideoFrame !== null) {
            try {
                pendingVideoFrame.close()
            } catch {
                // ignore frame close errors
            }
            pendingVideoFrame = null
            pendingVideoFrameDelta = false
        }
        decodeSubmitQueue.length = 0
        if (videoDecoder) {
            try {
                if (videoDecoder.state !== 'closed') {
                    videoDecoder.close()
                }
            } catch {
                // ignore decoder close errors
            }
            videoDecoder = null
        }
        decoderWidth = 0
        decoderHeight = 0
        decoderCodec = ''
        awaitingH264Keyframe = true
    }

    function requestKeyframe() {
        awaitingH264Keyframe = true
        if (ws?.state === SocketState.Connected) {
            ws.send(JSON.stringify({ type: 'request_keyframe' }))
        }
    }

    function handleVideoDecoderError() {
        closeVideoDecoder()
        if (!h264WebCodecsSupported) {
            return
        }
        consecutiveDecoderErrors += 1
        if (consecutiveDecoderErrors >= MAX_CONSECUTIVE_DECODER_ERRORS) {
            h264WebCodecsSupported = false
            h264FallbackTriggered = true
            if (ws?.state === SocketState.Connected) {
                ws.send(
                    JSON.stringify({
                        type: 'media_capabilities',
                        h264_webcodecs: false,
                    }),
                )
            }
            return
        }
        requestKeyframe()
    }

    function decodeH264Frame(
        annexB: Uint8Array,
        width: number,
        height: number,
        timestampMs: number,
        isKeyframe: boolean,
    ) {
        if (
            !h264WebCodecsSupported ||
            typeof VideoDecoder === 'undefined' ||
            typeof EncodedVideoChunk === 'undefined'
        ) {
            return
        }
        if (awaitingH264Keyframe && !isKeyframe) {
            return
        }
        try {
            if (!videoDecoder || videoDecoder.state === 'closed') {
                videoDecoder = new VideoDecoder({
                    output: (frame: VideoFrame) => {
                        consecutiveDecoderErrors = 0
                        const meta = decodeSubmitQueue.shift()
                        if (meta) {
                            lastDecodeMs = Math.max(
                                0,
                                performance.now() - meta.submittedAt,
                            )
                        }
                        const isDelta = meta?.isVisualDelta ?? true
                        if (pendingVideoFrame !== null) {
                            try {
                                pendingVideoFrame.close()
                            } catch {
                                // ignore frame close errors
                            }
                            clientSupersededDrops += 1
                            pendingVideoFrameDelta =
                                pendingVideoFrameDelta || isDelta
                        } else {
                            pendingVideoFrameDelta = isDelta
                        }
                        pendingVideoFrame = frame
                    },
                    error: () => {
                        handleVideoDecoderError()
                    },
                })
                decoderWidth = 0
                decoderHeight = 0
                decoderCodec = ''
            }

            const nextCodec = isKeyframe
                ? extractAvcCodecFromAnnexB(annexB)
                : decoderCodec || FALLBACK_AVC_CODEC
            const needsConfigure =
                videoDecoder.state !== 'configured' ||
                decoderWidth !== width ||
                decoderHeight !== height ||
                (isKeyframe && decoderCodec !== nextCodec)
            if (needsConfigure) {
                if (!isKeyframe) {
                    requestKeyframe()
                    return
                }
                try {
                    videoDecoder.configure({
                        codec: nextCodec,
                        codedWidth: width,
                        codedHeight: height,
                        optimizeForLatency: true,
                    })
                    decoderCodec = nextCodec
                } catch (configErr) {
                    if (nextCodec !== FALLBACK_AVC_CODEC) {
                        videoDecoder.configure({
                            codec: FALLBACK_AVC_CODEC,
                            codedWidth: width,
                            codedHeight: height,
                            optimizeForLatency: true,
                        })
                        decoderCodec = FALLBACK_AVC_CODEC
                    } else {
                        throw configErr
                    }
                }
                decoderWidth = width
                decoderHeight = height
            }

            if (
                !isKeyframe &&
                videoDecoder.decodeQueueSize > MAX_DECODE_QUEUE_SIZE
            ) {
                requestKeyframe()
                return
            }

            if (isKeyframe) {
                awaitingH264Keyframe = false
            }

            if (decodeSubmitQueue.length >= MAX_DECODE_SUBMIT_QUEUE) {
                decodeSubmitQueue.shift()
            }
            decodeSubmitQueue.push({
                submittedAt: performance.now(),
                isVisualDelta: annexB.byteLength > 250,
            })

            const chunk = new EncodedVideoChunk({
                type: isKeyframe ? 'key' : 'delta',
                timestamp: timestampMs * 1000,
                data: annexB,
            })
            videoDecoder.decode(chunk)
        } catch {
            handleVideoDecoderError()
        }
    }

    function startStream() {
        if (!sessionId) {
            return
        }
        const wsProto = location.protocol === 'https:' ? 'wss:' : 'ws:'
        ws = new ReconnectingWebSocket({
            url: `${wsProto}//${location.host}/@warpgate/api/web-rbi/sessions/${sessionId}/stream`,
            onOpen: () => {
                if (pingTimer) {
                    clearInterval(pingTimer)
                }
                if (rbiDebugEnabled) {
                    if (ws?.state === SocketState.Connected) {
                        ws.send(
                            JSON.stringify({
                                type: 'ping',
                                ts: Math.round(performance.now() * 1000),
                            }),
                        )
                    }
                    pingTimer = setInterval(() => {
                        if (ws?.state === SocketState.Connected) {
                            ws.send(
                                JSON.stringify({
                                    type: 'ping',
                                    ts: Math.round(performance.now() * 1000),
                                }),
                            )
                        }
                    }, 2000)
                } else {
                    pingTimer = setInterval(() => {
                        if (ws?.state === SocketState.Connected) {
                            ws.send(
                                JSON.stringify({
                                    type: 'ping',
                                    ts: Date.now(),
                                }),
                            )
                        }
                    }, 25000)
                }

                const isReconnect = hasConnectedOnce
                hasConnectedOnce = true
                if (isReconnect) {
                    closeVideoDecoder()
                }
                if (h264FallbackTriggered) {
                    h264WebCodecsSupported = false
                    if (ws?.state === SocketState.Connected) {
                        ws.send(
                            JSON.stringify({
                                type: 'media_capabilities',
                                h264_webcodecs: false,
                            }),
                        )
                    }
                } else {
                    consecutiveDecoderErrors = 0
                    void probeH264WebCodecs().then(h264_webcodecs => {
                        h264WebCodecsSupported = h264_webcodecs
                        h264ProbeResolved = true
                        if (ws?.state === SocketState.Connected) {
                            ws.send(
                                JSON.stringify({
                                    type: 'media_capabilities',
                                    h264_webcodecs,
                                }),
                            )
                            if (isReconnect && h264_webcodecs) {
                                requestKeyframe()
                            }
                        }
                    })
                }
            },
            onMessage: onWsMessage,
        })
        ws.connect()
    }

    function onWsMessage(data: string | ArrayBuffer) {
        if (!ws) {
            return
        }
        if (data instanceof ArrayBuffer) {
            if (data.byteLength < 18) {
                return
            }
            const view = new DataView(data)
            // Verify magic "WRBI" (0x57, 0x52, 0x42, 0x49)
            if (
                view.getUint8(0) !== 0x57 ||
                view.getUint8(1) !== 0x52 ||
                view.getUint8(2) !== 0x42 ||
                view.getUint8(3) !== 0x49
            ) {
                return
            }
            const version = view.getUint8(4)
            if (version === 1) {
                const formatByte = view.getUint8(5)
                if (formatByte !== 0 && formatByte !== 1) {
                    return
                }
                const format: 'jpeg' | 'webp' =
                    formatByte === 1 ? 'webp' : 'jpeg'
                const width = view.getUint16(6, false)
                const height = view.getUint16(8, false)
                if (width === 0 || height === 0) {
                    return
                }
                const seq = Number(view.getBigUint64(10, false))
                const rawBytes = new Uint8Array(data, 18)
                // Keep only the latest unrendered frame (drop-oldest on client side too)
                latestFrame = { rawBytes, width, height, format, seq }
                return
            }
            if (version === 2) {
                if (data.byteLength < 24) {
                    return
                }
                const formatByte = view.getUint8(5)
                if (formatByte !== 2) {
                    return
                }
                const flags = view.getUint8(6)
                const reserved = view.getUint8(7)
                if ((flags & ~0x01) !== 0 || reserved !== 0) {
                    return
                }
                const isKeyframe = (flags & 0x01) !== 0
                const width = view.getUint16(8, false)
                const height = view.getUint16(10, false)
                if (width === 0 || height === 0) {
                    return
                }
                const timestampMs = view.getUint32(20, false)
                const annexB = new Uint8Array(data, 24)
                if (annexB.byteLength === 0) {
                    return
                }
                decodeH264Frame(annexB, width, height, timestampMs, isKeyframe)
                return
            }
            return
        }
        if (typeof data !== 'string') {
            return
        }
        let msg: RbiServerMessage
        try {
            msg = JSON.parse(data) as RbiServerMessage
        } catch {
            return
        }
        switch (msg.type) {
            case 'phase':
                phase = msg
                if (msg.phase === 'connected') {
                    const size = viewportSize()
                    if (size) {
                        sendResize(size)
                    }
                    if (h264FallbackTriggered) {
                        send({
                            type: 'media_capabilities',
                            h264_webcodecs: false,
                        })
                    } else if (h264ProbeResolved) {
                        send({
                            type: 'media_capabilities',
                            h264_webcodecs: h264WebCodecsSupported,
                        })
                    }
                }
                if (msg.phase === 'closed') {
                    pendingPointer = null
                    pendingWheel = null
                    activeFileChooser = null
                    readyDownloads = []
                    downloadTrayOpen = false
                    transferUploadEnabled = false
                    transferDownloadEnabled = false
                    closeVideoDecoder()
                    ws.close()
                }
                break
            case 'frame':
                if (msg.width <= 0 || msg.height <= 0) {
                    break
                }
                // Keep only the latest unrendered frame (drop-oldest on client side too)
                latestFrame = {
                    data: msg.data,
                    width: msg.width,
                    height: msg.height,
                    format: msg.format ?? 'jpeg',
                    seq: msg.seq,
                }
                break
            case 'resize_ack':
                viewportCssWidth = msg.width
                viewportCssHeight = msg.height
                streamWidth = msg.stream_width ?? msg.width
                streamHeight = msg.stream_height ?? msg.height
                effectiveDpr = msg.effective_dpr ?? 1
                // Zero black-flash: in WRBI v2 H.264 mode, keep the current canvas backing bitmap
                // intact until `tick()` atomically resizes and draws the first decoded VideoFrame
                // at the new resolution.
                if (
                    !h264WebCodecsSupported &&
                    !videoDecoder &&
                    canvas &&
                    (canvas.width !== streamWidth ||
                        canvas.height !== streamHeight)
                ) {
                    canvas.width = streamWidth
                    canvas.height = streamHeight
                }
                refreshDebugHud(true)
                break
            case 'transfer_blocked':
                showTransferBlockedToast(msg.channel)
                break
            case 'navigation_state':
                currentUrl = msg.url
                if (!urlInputFocused) {
                    urlInput = msg.url
                }
                canGoBack = msg.can_go_back
                canGoForward = msg.can_go_forward
                dismissErrorToast()
                break
            case 'cursor_changed':
                remoteCursor = msg.cursor || 'default'
                break
            case 'file_chooser_requested':
                activeFileChooser = {
                    request_id: msg.request_id,
                    multiple: msg.multiple,
                    accept: msg.accept ?? [],
                    max_file_size_bytes: msg.max_file_size_bytes,
                    allowed_mime_types: msg.allowed_mime_types ?? [],
                }
                uploadError = null
                uploadInProgress = false
                break
            case 'download_ready':
                readyDownloads = [
                    {
                        transfer_id: msg.transfer_id,
                        filename: msg.filename,
                        size_bytes: msg.size_bytes,
                        mime_type: msg.mime_type,
                        sha256: msg.sha256,
                    },
                    ...readyDownloads.filter(
                        d => d.transfer_id !== msg.transfer_id,
                    ),
                ]
                downloadTrayOpen = true
                break
            case 'file_transfer_error': {
                const prefix = msg.channel === 'upload' ? 'Upload' : 'Download'
                const target = msg.filename ? ` (${msg.filename})` : ''
                showErrorToast(`${prefix} blocked${target}: ${msg.reason}`)
                break
            }
            case 'transfer_capabilities':
                transferUploadEnabled = msg.upload === true
                transferDownloadEnabled = msg.download === true
                break
            case 'pong':
                if (rbiDebugEnabled) {
                    wsRttMs = Math.max(
                        0,
                        (performance.now() * 1000 - msg.ts) / 1000,
                    )
                    serverH264Active = msg.h264_active
                    serverOutboxQueued = msg.outbox_queued
                    refreshDebugHud(true)
                }
                break
            case 'error':
                showErrorToast(msg.message)
                break
        }
    }

    async function paintLatestFrame() {
        if (renderingFrame || !latestFrame || !canvas || !ctx) {
            return
        }
        const frame = latestFrame
        latestFrame = null
        renderingFrame = true
        try {
            if (frame.rawBytes) {
                const mime =
                    frame.format === 'webp' ? 'image/webp' : 'image/jpeg'
                const blob = new Blob([frame.rawBytes], { type: mime })
                const bitmap = await createImageBitmap(blob)
                try {
                    if (!canvas || !ctx) {
                        return
                    }
                    if (
                        canvas.width !== frame.width ||
                        canvas.height !== frame.height
                    ) {
                        canvas.width = frame.width
                        canvas.height = frame.height
                    }
                    ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height)
                    painted = true
                    recordPaintedFrame('v1', frame.width, frame.height, true)
                } finally {
                    bitmap.close()
                }
            } else if (frame.data !== undefined) {
                const mime =
                    frame.format === 'webp' ? 'image/webp' : 'image/jpeg'
                const img = new Image()
                await new Promise<void>((resolve, reject) => {
                    img.onload = () => resolve()
                    img.onerror = () => reject(new Error('Frame decode failed'))
                    img.src = `data:${mime};base64,${frame.data}`
                })
                if (!canvas || !ctx) {
                    return
                }
                if (
                    canvas.width !== frame.width ||
                    canvas.height !== frame.height
                ) {
                    canvas.width = frame.width
                    canvas.height = frame.height
                }
                ctx.drawImage(img, 0, 0, canvas.width, canvas.height)
                painted = true
                recordPaintedFrame('v1', frame.width, frame.height, true)
            }
        } catch {
            // Skip corrupted frame and wait for the next live frame
        } finally {
            renderingFrame = false
        }
    }

    function tick() {
        if (pendingVideoFrame !== null) {
            const frame = pendingVideoFrame
            const isVisualDelta = pendingVideoFrameDelta
            pendingVideoFrame = null
            pendingVideoFrameDelta = false
            try {
                if (canvas && ctx) {
                    const w =
                        frame.displayWidth || frame.codedWidth || streamWidth
                    const h =
                        frame.displayHeight || frame.codedHeight || streamHeight
                    if (canvas.width !== w || canvas.height !== h) {
                        canvas.width = w
                        canvas.height = h
                    }
                    streamWidth = w
                    streamHeight = h
                    ctx.drawImage(frame, 0, 0, canvas.width, canvas.height)
                    painted = true
                    recordPaintedFrame('h264', w, h, isVisualDelta)
                }
            } finally {
                frame.close()
            }
        } else if (latestFrame && !renderingFrame) {
            void paintLatestFrame()
        }
        if (pendingPointer) {
            send({ type: 'mouse_move', ...pendingPointer })
            pendingPointer = null
        }
        if (pendingWheel) {
            send({ type: 'wheel', ...pendingWheel })
            pendingWheel = null
        }
        rafHandle = requestAnimationFrame(tick)
    }

    function cdpModifiers(e: MouseEvent | KeyboardEvent): number {
        let m = 0
        if (e.altKey) m |= 1
        if (e.ctrlKey) m |= 2
        if (e.metaKey) m |= 4
        if (e.shiftKey) m |= 8
        return m
    }

    function mouseButtonName(
        button: number,
    ): 'left' | 'middle' | 'right' | 'back' | 'forward' | 'none' {
        switch (button) {
            case 0:
                return 'left'
            case 1:
                return 'middle'
            case 2:
                return 'right'
            case 3:
                return 'back'
            case 4:
                return 'forward'
            default:
                return 'none'
        }
    }

    function canvasCoords(e: MouseEvent): { x: number; y: number } {
        if (!canvas) {
            return { x: 0, y: 0 }
        }
        const rect = canvas.getBoundingClientRect()
        if (rect.width <= 0 || rect.height <= 0) {
            return { x: 0, y: 0 }
        }
        const x = ((e.clientX - rect.left) * viewportCssWidth) / rect.width
        const y = ((e.clientY - rect.top) * viewportCssHeight) / rect.height
        return {
            x: Math.max(0, Math.min(viewportCssWidth, Math.round(x))),
            y: Math.max(0, Math.min(viewportCssHeight, Math.round(y))),
        }
    }

    function onMouseMove(e: MouseEvent) {
        if (!connected) {
            return
        }
        const { x, y } = canvasCoords(e)
        pendingPointer = { x, y, modifiers: cdpModifiers(e) }
    }

    function onMouseButton(e: MouseEvent, pressed: boolean) {
        if (!connected) {
            return
        }
        if (pressed) {
            canvas?.focus()
            recordInputProbe()
        }
        e.preventDefault()
        const { x, y } = canvasCoords(e)
        pendingPointer = null
        send({
            type: 'mouse_button',
            x,
            y,
            button: mouseButtonName(e.button),
            pressed,
            click_count: Math.min(255, Math.max(1, e.detail || 1)),
            modifiers: cdpModifiers(e),
        })
    }

    function onWheel(e: WheelEvent) {
        if (!connected) {
            return
        }
        e.preventDefault()
        recordInputProbe()
        const { x, y } = canvasCoords(e)
        const modifiers = cdpModifiers(e)
        const scaleX =
            e.deltaMode === 1
                ? 36
                : e.deltaMode === 2
                  ? viewportCssWidth || 1280
                  : 1
        const scaleY =
            e.deltaMode === 1
                ? 36
                : e.deltaMode === 2
                  ? viewportCssHeight || 720
                  : 1
        const deltaX = e.deltaX * scaleX
        const deltaY = e.deltaY * scaleY
        if (pendingWheel) {
            pendingWheel.x = x
            pendingWheel.y = y
            pendingWheel.delta_x += deltaX
            pendingWheel.delta_y += deltaY
            pendingWheel.modifiers = modifiers
        } else {
            pendingWheel = {
                x,
                y,
                delta_x: deltaX,
                delta_y: deltaY,
                modifiers,
            }
        }
    }

    function isLocalControlElement(el: EventTarget | null): boolean {
        if (
            el instanceof HTMLInputElement ||
            el instanceof HTMLTextAreaElement ||
            el instanceof HTMLButtonElement
        ) {
            return true
        }
        if (el instanceof Element) {
            return el.closest('input, textarea, button') !== null
        }
        return false
    }

    function isLocalControlFocused(target: EventTarget | null): boolean {
        return (
            activeFileChooser !== null ||
            isLocalControlElement(target) ||
            isLocalControlElement(document.activeElement)
        )
    }

    function goBack() {
        send({ type: 'go_back' })
    }

    function goForward() {
        send({ type: 'go_forward' })
    }

    function reloadPage() {
        send({ type: 'reload' })
    }

    function submitUrl(e: SubmitEvent) {
        e.preventDefault()
        const trimmed = urlInput.trim()
        if (!trimmed) {
            return
        }
        dismissErrorToast()
        send({ type: 'navigate', url: trimmed })
        urlInputElement?.blur()
        canvas?.focus()
    }

    function onKey(e: KeyboardEvent, down: boolean) {
        const keyId = e.code || e.key
        if (!connected) {
            if (!down) {
                suppressedKeys.delete(keyId)
            }
            return
        }
        if (down) {
            if (isLocalControlFocused(e.target)) {
                suppressedKeys.add(keyId)
                return
            }
            // Let Ctrl+V / Cmd+V trigger the browser's native paste event so onPaste can send clipboard_paste.
            if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'v') {
                suppressedKeys.add(keyId)
                return
            }
        } else {
            if (
                suppressedKeys.delete(keyId) ||
                isLocalControlFocused(e.target)
            ) {
                return
            }
            if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'v') {
                return
            }
        }
        e.preventDefault()
        if (down) {
            recordInputProbe()
        }
        const text =
            down && e.key.length === 1 && !e.ctrlKey && !e.metaKey
                ? e.key
                : undefined
        send({
            type: 'key',
            event_type: down ? 'key_down' : 'key_up',
            key: e.key,
            code: e.code,
            text,
            windows_virtual_key_code: e.keyCode || undefined,
            modifiers: cdpModifiers(e),
        })
    }

    function onPaste(e: ClipboardEvent) {
        if (!connected || isLocalControlFocused(e.target)) {
            return
        }
        const text = e.clipboardData?.getData('text/plain')
        if (!text) {
            return
        }
        e.preventDefault()
        send({
            type: 'clipboard_paste',
            text,
        })
    }

    function toggleFullscreen() {
        if (document.fullscreenElement) {
            void document.exitFullscreen()
        } else {
            void rootElement?.requestFullscreen()
        }
    }

    async function disconnect() {
        pendingPointer = null
        pendingWheel = null
        closeVideoDecoder()
        ws?.close()
        if (sessionId) {
            try {
                await api.deleteWebRbiSession({ sessionId })
            } catch {
                // ignore
            }
        }
        window.close()
        location.href = '/@warpgate/#/'
    }

    async function startSession(targetId: string): Promise<void> {
        const size = viewportSize()
        const { sessionId: id } = await api.createWebRbiSession({
            createWebRbiSessionBody: {
                targetId,
                width: size?.width,
                height: size?.height,
                devicePixelRatio: size?.devicePixelRatio,
            },
        })
        sessionId = id
        history.replaceState(history.state, '', `#/web-rbi/${id}`)
    }

    let resizeObserver: ResizeObserver | undefined
    let dprMediaQuery: MediaQueryList | undefined
    let dprChangeHandler: (() => void) | undefined
    let windowResizeHandler: (() => void) | undefined

    function emitViewportResize() {
        const size = viewportSize()
        if (size) {
            resizeRequests.next(size)
        }
    }

    function watchDevicePixelRatio() {
        if (dprMediaQuery && dprChangeHandler) {
            dprMediaQuery.removeEventListener('change', dprChangeHandler)
        }
        if (typeof window === 'undefined' || !window.matchMedia) {
            return
        }
        dprMediaQuery = window.matchMedia(
            `(resolution: ${window.devicePixelRatio}dppx)`,
        )
        dprChangeHandler = () => {
            emitViewportResize()
            watchDevicePixelRatio()
        }
        dprMediaQuery.addEventListener('change', dprChangeHandler)
    }

    onMount(async () => {
        if (canvas) {
            canvas.width = streamWidth
            canvas.height = streamHeight
            ctx =
                canvas.getContext('2d', {
                    alpha: false,
                    desynchronized: true,
                }) ?? canvas.getContext('2d')
        }
        if (viewportArea) {
            resizeObserver = new ResizeObserver(emitViewportResize)
            resizeObserver.observe(viewportArea)
        }
        windowResizeHandler = emitViewportResize
        window.addEventListener('resize', windowResizeHandler)
        watchDevicePixelRatio()
        rafHandle = requestAnimationFrame(tick)
        if (rbiDebugEnabled) {
            refreshDebugHud(true)
            hudTimer = setInterval(() => refreshDebugHud(true), 500)
        }
        try {
            if (!sessionId && params.targetId) {
                opening = true
                try {
                    await startSession(params.targetId)
                } finally {
                    opening = false
                }
            }
            if (!sessionId) {
                sessionNotFound = true
                return
            }
            sessionInfo = await api.getWebRbiSession({ sessionId })
        } catch (e) {
            if (await handleReauthError(e)) {
                return
            }
            notice = await stringifyError(e)
            if (e instanceof ResponseError && e.response.status === 404) {
                sessionNotFound = true
            }
            return
        }
        startStream()
    })

    const originalTitle = document.title
    $effect(() => {
        const targetName = sessionInfo?.targetName
        if (targetName) {
            document.title = `${targetName} (Remote Browser) - ${originalTitle}`
        }
    })

    onDestroy(() => {
        pendingPointer = null
        pendingWheel = null
        closeVideoDecoder()
        ws?.close()
        resizeObserver?.disconnect()
        if (windowResizeHandler) {
            window.removeEventListener('resize', windowResizeHandler)
        }
        if (dprMediaQuery && dprChangeHandler) {
            dprMediaQuery.removeEventListener('change', dprChangeHandler)
        }
        resizeSubscription.unsubscribe()
        if (rafHandle !== null) {
            cancelAnimationFrame(rafHandle)
        }
        if (pingTimer !== null) {
            clearInterval(pingTimer)
        }
        if (hudTimer !== null) {
            clearInterval(hudTimer)
        }
        if (toastTimer !== null) {
            clearTimeout(toastTimer)
        }
        if (errorToastTimer !== null) {
            clearTimeout(errorToastTimer)
        }
    })

    loadTheme('dark')
</script>

<svelte:window
    onkeydown={e => onKey(e, true)}
    onkeyup={e => onKey(e, false)}
    onblur={() => suppressedKeys.clear()}
    onpaste={onPaste}
/>
<svelte:document
    onfullscreenchange={() => (isFullscreen = !!document.fullscreenElement)}
/>

<div class="rbi-web-client d-flex flex-column" bind:this={rootElement}>
    <div class="toolbar d-flex align-items-center gap-2 p-2">
        <span class="badge bg-secondary d-flex align-items-center gap-1">
            <Fa icon={faShieldHalved} fw />
            Isolated Browser
        </span>
        <span class="text-muted small text-truncate target-name">
            {sessionInfo?.targetName ?? ''}
        </span>
        <div class="nav-controls d-flex align-items-center gap-1">
            <button
                type="button"
                class="btn btn-sm btn-link nav-btn"
                title="Back"
                aria-label="Back"
                disabled={!connected || !canGoBack}
                onclick={goBack}
            >
                <Fa icon={faArrowLeft} fw />
            </button>
            <button
                type="button"
                class="btn btn-sm btn-link nav-btn"
                title="Forward"
                aria-label="Forward"
                disabled={!connected || !canGoForward}
                onclick={goForward}
            >
                <Fa icon={faArrowRight} fw />
            </button>
            <button
                type="button"
                class="btn btn-sm btn-link nav-btn"
                title="Reload"
                aria-label="Reload"
                disabled={!connected}
                onclick={reloadPage}
            >
                <Fa icon={faRotateRight} fw />
            </button>
        </div>
        <form class="url-bar-form flex-grow-1 me-auto" onsubmit={submitUrl}>
            <input
                bind:this={urlInputElement}
                bind:value={urlInput}
                type="url"
                class="form-control form-control-sm url-input"
                placeholder="https://..."
                aria-label="URL"
                disabled={!connected}
                onfocus={() => {
                    urlInputFocused = true
                }}
                onblur={() => {
                    urlInputFocused = false
                    urlInput = currentUrl
                }}
                onkeydown={e => {
                    if (e.key === 'Escape') {
                        urlInput = currentUrl
                        urlInputElement?.blur()
                        canvas?.focus()
                    }
                }}
            >
        </form>
        {#if !opening}
            <div class="me-3">
                <WebClientStatus
                    {phase}
                    socket={ws}
                    {sessionNotFound}
                    {notice}
                />
            </div>
        {/if}
        {#if fileTransferHint}
            <span
                class="badge transfer-policy-indicator d-inline-flex align-items-center gap-1"
                role="note"
                title={fileTransferHint.tooltip}
                aria-label={fileTransferHint.tooltip}
            >
                {#if transferUploadEnabled}
                    <Fa icon={faUpload} fw />
                {/if}
                {#if transferDownloadEnabled}
                    <Fa icon={faDownload} fw />
                {/if}
                <span class="d-none d-lg-inline">{fileTransferHint.label}</span>
            </span>
        {/if}
        {#if readyDownloads.length > 0}
            <button
                type="button"
                class="btn btn-sm btn-outline-info d-flex align-items-center gap-1"
                title="Verified downloads ready"
                aria-label="Toggle downloads tray"
                onclick={() => (downloadTrayOpen = !downloadTrayOpen)}
            >
                <Fa icon={faDownload} fw />
                <span>{readyDownloads.length}</span>
            </button>
        {/if}
        <button
            type="button"
            class="btn btn-link"
            title={isFullscreen ? 'Exit fullscreen' : 'Fullscreen'}
            onclick={toggleFullscreen}
        >
            <Fa icon={isFullscreen ? faCompress : faExpand} fw />
        </button>
        <Button color="danger" size="sm" onclick={disconnect}>
            Disconnect
        </Button>
    </div>

    {#if errorToast || transferToast}
        <div class="transfer-toast-container d-flex flex-column gap-2">
            {#if errorToast}
                <div role="alert" aria-live="assertive">
                    <Alert
                        color="danger"
                        class="d-flex align-items-center gap-2 mb-0 shadow"
                    >
                        <Fa icon={faWarning} fw />
                        <span class="flex-grow-1">{errorToast.text}</span>
                        <button
                            type="button"
                            class="btn btn-sm btn-link text-reset p-0"
                            aria-label="Dismiss error"
                            onclick={dismissErrorToast}
                        >
                            <Fa icon={faTimes} fw />
                        </button>
                    </Alert>
                </div>
            {/if}
            {#if transferToast}
                <div role="status" aria-live="polite">
                    <Alert
                        color="warning"
                        class="d-flex align-items-center gap-2 mb-0 shadow"
                    >
                        <Fa icon={faShieldHalved} fw />
                        <span class="flex-grow-1">{transferToast.text}</span>
                        <button
                            type="button"
                            class="btn btn-sm btn-link text-reset p-0"
                            aria-label="Dismiss notification"
                            onclick={dismissToast}
                        >
                            <Fa icon={faTimes} fw />
                        </button>
                    </Alert>
                </div>
            {/if}
        </div>
    {/if}

    {#if downloadTrayOpen && readyDownloads.length > 0}
        <div class="download-tray shadow p-3 rounded">
            <div class="d-flex align-items-center justify-content-between mb-2">
                <strong class="small d-flex align-items-center gap-2">
                    <Fa icon={faDownload} fw />
                    Verified downloads
                </strong>
                <button
                    type="button"
                    class="btn btn-sm btn-link text-reset p-0"
                    aria-label="Close downloads tray"
                    onclick={() => (downloadTrayOpen = false)}
                >
                    <Fa icon={faTimes} fw />
                </button>
            </div>
            <div class="d-flex flex-column gap-2">
                {#each readyDownloads as item (item.transfer_id)}
                    <div class="download-item p-2 rounded">
                        <div
                            class="small fw-semibold text-truncate"
                            title={item.filename}
                        >
                            {item.filename}
                        </div>
                        <div class="text-muted xsmall">
                            {formatBytes(item.size_bytes)} · {item.mime_type}
                        </div>
                        <div
                            class="text-muted xsmall font-monospace text-truncate"
                            title={item.sha256}
                        >
                            SHA-256: {item.sha256}
                        </div>
                        <div class="d-flex gap-2 mt-2">
                            <a
                                class="btn btn-sm btn-primary flex-grow-1"
                                href={downloadTransferUrl(item.transfer_id)}
                                download={item.filename}
                                onclick={() => {
                                    setTimeout(
                                        () =>
                                            markDownloadConsumed(
                                                item.transfer_id,
                                            ),
                                        250,
                                    )
                                }}
                            >
                                Download
                            </a>
                            <button
                                type="button"
                                class="btn btn-sm btn-outline-secondary"
                                onclick={() =>
                                    dismissDownload(item.transfer_id)}
                            >
                                Dismiss
                            </button>
                        </div>
                    </div>
                {/each}
            </div>
        </div>
    {/if}

    {#if activeFileChooser}
        <div
            class="file-chooser-backdrop d-flex align-items-center justify-content-center"
        >
            <div
                class="file-chooser-modal p-4 rounded shadow"
                role="dialog"
                aria-modal="true"
                aria-labelledby="rbi-upload-title"
            >
                <div
                    class="d-flex align-items-center justify-content-between mb-3"
                >
                    <h6
                        id="rbi-upload-title"
                        class="mb-0 d-flex align-items-center gap-2"
                    >
                        <Fa icon={faUpload} fw />
                        Upload file to isolated browser
                    </h6>
                    <button
                        type="button"
                        class="btn btn-sm btn-link text-reset p-0"
                        aria-label="Cancel upload"
                        disabled={uploadInProgress}
                        onclick={cancelFileChooser}
                    >
                        <Fa icon={faTimes} fw />
                    </button>
                </div>
                <p class="small text-muted mb-2">
                    Max size:
                    <strong
                        >{formatBytes(
                            activeFileChooser.max_file_size_bytes,
                        )}</strong
                    >
                </p>
                {#if activeFileChooser.allowed_mime_types.length > 0}
                    <div class="small text-muted mb-3">
                        Allowed types:
                        <span class="font-monospace">
                            {activeFileChooser.allowed_mime_types.join(', ')}
                        </span>
                    </div>
                {:else}
                    <Alert color="warning" class="small py-2">
                        No MIME types are allowlisted for this target; uploads
                        will be rejected.
                    </Alert>
                {/if}
                <input
                    bind:this={uploadFileInput}
                    type="file"
                    class="form-control form-control-sm mb-3"
                    disabled={uploadInProgress}
                    accept={activeFileChooser.allowed_mime_types.join(',')}
                >
                {#if uploadError}
                    <Alert color="danger" class="small py-2 mb-3">
                        {uploadError}
                    </Alert>
                {/if}
                <div class="d-flex justify-content-end gap-2">
                    <Button
                        color="secondary"
                        size="sm"
                        disabled={uploadInProgress}
                        onclick={cancelFileChooser}
                    >
                        Cancel
                    </Button>
                    <Button
                        color="primary"
                        size="sm"
                        disabled={uploadInProgress ||
                            activeFileChooser.allowed_mime_types.length === 0}
                        onclick={() => void handleUploadSelected()}
                    >
                        {uploadInProgress
                            ? 'Inspecting & uploading...'
                            : 'Upload'}
                    </Button>
                </div>
            </div>
        </div>
    {/if}

    <div
        bind:this={viewportArea}
        class="viewport-area flex-grow-1 d-flex align-items-center justify-content-center position-relative"
    >
        {#if rbiDebugEnabled && debugHudText}
            <div class="rbi-debug-hud" aria-hidden="true">{debugHudText}</div>
        {/if}
        {#if isClosedOrRevoked}
            <div class="closed-overlay text-center p-4">
                <h5 class="mb-2">Remote browser session ended</h5>
                <p class="text-muted mb-3">
                    {#if notice}
                        {notice}
                    {:else if sessionNotFound}
                        This session was not found, expired, or was revoked.
                    {:else}
                        The isolated browser session has been closed or revoked.
                    {/if}
                </p>
                <a class="btn btn-primary btn-sm" href="/@warpgate/#/">
                    Return to targets
                </a>
            </div>
        {:else}
            <canvas
                bind:this={canvas}
                class:painted
                style:cursor={remoteCursor}
                tabindex="0"
                onmousemove={onMouseMove}
                onmousedown={e => onMouseButton(e, true)}
                onmouseup={e => onMouseButton(e, false)}
                onwheel={onWheel}
                oncontextmenu={e => e.preventDefault()}
            ></canvas>
        {/if}
    </div>
</div>

<style lang="scss">
    :global(body) {
        margin: 0;
        overflow: hidden;
    }

    .rbi-web-client {
        height: 100vh;
        background: black;
        position: relative;
    }

    .toolbar {
        flex-shrink: 0;
        margin: 10px;
        background: black;
        border-radius: 10px;
    }

    .target-name {
        max-width: 180px;
    }

    .transfer-policy-indicator {
        background: rgba(255, 255, 255, 0.08);
        border: 1px solid rgba(255, 255, 255, 0.18);
        color: #dee2e6;
        font-weight: 500;
        cursor: help;
    }

    .nav-btn {
        color: #dee2e6;
        padding: 0.2rem 0.4rem;

        &:disabled {
            opacity: 0.35;
        }
    }

    .url-bar-form {
        min-width: 180px;
        max-width: 640px;
    }

    .url-input {
        background: rgba(255, 255, 255, 0.08);
        border-color: rgba(255, 255, 255, 0.18);
        color: #f8f9fa;

        &:focus {
            background: rgba(255, 255, 255, 0.14);
            border-color: rgba(255, 255, 255, 0.4);
            color: #ffffff;
            box-shadow: none;
        }

        &::placeholder {
            color: rgba(255, 255, 255, 0.4);
        }
    }

    .transfer-toast-container {
        position: fixed;
        top: 68px;
        right: 20px;
        z-index: 1050;
        max-width: 420px;
    }

    .download-tray {
        position: fixed;
        top: 68px;
        right: 20px;
        z-index: 1060;
        width: 340px;
        max-height: 60vh;
        overflow-y: auto;
        background: #1b1f23;
        color: #f8f9fa;
        border: 1px solid rgba(255, 255, 255, 0.14);
    }

    .download-item {
        background: rgba(255, 255, 255, 0.05);
        border: 1px solid rgba(255, 255, 255, 0.08);
    }

    .xsmall {
        font-size: 0.72rem;
    }

    .file-chooser-backdrop {
        position: fixed;
        inset: 0;
        z-index: 1080;
        background: rgba(0, 0, 0, 0.65);
    }

    .file-chooser-modal {
        width: min(92vw, 480px);
        background: #1b1f23;
        color: #f8f9fa;
        border: 1px solid rgba(255, 255, 255, 0.16);
    }

    .viewport-area {
        overflow: auto;
    }

    .rbi-debug-hud {
        position: absolute;
        top: 8px;
        left: 8px;
        z-index: 20;
        pointer-events: none;
        user-select: none;
        font-family:
            ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 11px;
        line-height: 1.3;
        padding: 4px 8px;
        border-radius: 4px;
        background: rgba(0, 0, 0, 0.72);
        color: #e6f4ea;
        border: 1px solid rgba(255, 255, 255, 0.16);
        white-space: nowrap;
    }

    .closed-overlay {
        color: #f8f9fa;
        max-width: 460px;
    }

    canvas {
        max-width: 100%;
        max-height: 100%;
        outline: none;
        opacity: 0;
        transition: opacity 0.35s ease-in-out;

        &.painted {
            opacity: 1;
        }
    }
</style>
