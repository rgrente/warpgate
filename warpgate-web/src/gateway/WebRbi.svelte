<script lang="ts">
    import {
        faCompress,
        faExpand,
        faShieldHalved,
        faTimes,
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
        | { type: 'resize_ack'; width: number; height: number }
        | { type: 'transfer_blocked'; channel: TransferChannel }
        | { type: 'error'; message: string }

    interface TransferToast {
        id: number
        channel: TransferChannel
        text: string
    }

    // svelte-ignore state_referenced_locally
    let sessionId = $state(params.sessionId)

    let rootElement: HTMLDivElement | undefined = $state()
    let viewportArea: HTMLDivElement | undefined = $state()
    let canvas: HTMLCanvasElement | undefined = $state()
    let ctx: CanvasRenderingContext2D | null = null

    let painted = $state(false)
    let isFullscreen = $state(false)
    let phase = $state<SessionPhase | null>(null)
    let notice: string | null = $state(null)
    let sessionNotFound = $state(false)
    let opening = $state(false)
    let sessionInfo = $state<WebClientSessionInfo | null>(null)
    let viewportWidth = $state(1280)
    let viewportHeight = $state(720)
    let transferToast: TransferToast | null = $state(null)
    let toastTimer: ReturnType<typeof setTimeout> | null = null
    let nextToastId = 1

    let ws = $state<ReconnectingWebSocket | undefined>()
    let latestFrame: {
        data: string
        width: number
        height: number
        format: 'jpeg' | 'webp'
        seq: number
    } | null = null
    let renderingFrame = false
    let pendingPointer: { x: number; y: number; modifiers: number } | null =
        null
    let rafHandle: number | null = null
    let pingTimer: ReturnType<typeof setInterval> | null = null

    const connected = $derived(
        phase?.phase === 'connected' && ws?.state === SocketState.Connected,
    )
    const isClosedOrRevoked = $derived(
        sessionNotFound || phase?.phase === 'closed',
    )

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

    function viewportSize(): { width: number; height: number } | null {
        const width = Math.floor(viewportArea?.clientWidth ?? window.innerWidth)
        const height = Math.floor(
            viewportArea?.clientHeight ?? window.innerHeight,
        )
        if (width < 1 || height < 1) {
            return null
        }
        return { width, height }
    }

    interface ViewportSize {
        width: number
        height: number
    }

    const resizeRequests = new Subject<ViewportSize>()

    function sendResize(size: ViewportSize) {
        send({ type: 'resize', width: size.width, height: size.height })
    }

    const resizeSubscription = resizeRequests
        .pipe(
            debounceTime(250),
            distinctUntilChanged(
                (a, b) => a.width === b.width && a.height === b.height,
            ),
        )
        .subscribe(sendResize)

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
                pingTimer = setInterval(() => {
                    if (ws?.state === SocketState.Connected) {
                        ws.send(
                            JSON.stringify({ type: 'ping', ts: Date.now() }),
                        )
                    }
                }, 25000)
            },
            onMessage: onWsMessage,
        })
        ws.connect()
    }

    function onWsMessage(data: string | ArrayBuffer) {
        if (!ws || typeof data !== 'string') {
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
                }
                if (msg.phase === 'closed') {
                    ws.close()
                }
                break
            case 'frame':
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
                viewportWidth = msg.width
                viewportHeight = msg.height
                if (canvas) {
                    canvas.width = msg.width
                    canvas.height = msg.height
                }
                break
            case 'transfer_blocked':
                showTransferBlockedToast(msg.channel)
                break
            case 'error':
                notice = msg.message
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
            const mime = frame.format === 'webp' ? 'image/webp' : 'image/jpeg'
            const img = new Image()
            await new Promise<void>((resolve, reject) => {
                img.onload = () => resolve()
                img.onerror = () => reject(new Error('Frame decode failed'))
                img.src = `data:${mime};base64,${frame.data}`
            })
            if (canvas.width !== frame.width || canvas.height !== frame.height) {
                canvas.width = frame.width
                canvas.height = frame.height
            }
            ctx.drawImage(img, 0, 0, canvas.width, canvas.height)
            painted = true
        } catch {
            // Skip corrupted frame and wait for the next live frame
        } finally {
            renderingFrame = false
        }
    }

    function tick() {
        if (latestFrame && !renderingFrame) {
            void paintLatestFrame()
        }
        if (pendingPointer) {
            send({ type: 'mouse_move', ...pendingPointer })
            pendingPointer = null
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
        const x = ((e.clientX - rect.left) * canvas.width) / rect.width
        const y = ((e.clientY - rect.top) * canvas.height) / rect.height
        return {
            x: Math.max(0, Math.min(canvas.width, Math.round(x))),
            y: Math.max(0, Math.min(canvas.height, Math.round(y))),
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
        const { x, y } = canvasCoords(e)
        send({
            type: 'wheel',
            x,
            y,
            delta_x: e.deltaX,
            delta_y: e.deltaY,
            modifiers: cdpModifiers(e),
        })
    }

    function onKey(e: KeyboardEvent, down: boolean) {
        if (!connected) {
            return
        }
        // Let Ctrl+V / Cmd+V trigger the browser's native paste event so onPaste can send clipboard_paste.
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'v') {
            return
        }
        e.preventDefault()
        const text = down && e.key.length === 1 && !e.ctrlKey && !e.metaKey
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
        if (!connected) {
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
            },
        })
        sessionId = id
        history.replaceState(history.state, '', `#/web-rbi/${id}`)
    }

    let resizeObserver: ResizeObserver | undefined

    onMount(async () => {
        if (canvas) {
            canvas.width = viewportWidth
            canvas.height = viewportHeight
            ctx = canvas.getContext('2d', { alpha: false })
        }
        if (viewportArea) {
            resizeObserver = new ResizeObserver(() => {
                const size = viewportSize()
                if (size) {
                    resizeRequests.next(size)
                }
            })
            resizeObserver.observe(viewportArea)
        }
        rafHandle = requestAnimationFrame(tick)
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
        ws?.close()
        resizeObserver?.disconnect()
        resizeSubscription.unsubscribe()
        if (rafHandle !== null) {
            cancelAnimationFrame(rafHandle)
        }
        if (pingTimer !== null) {
            clearInterval(pingTimer)
        }
        if (toastTimer !== null) {
            clearTimeout(toastTimer)
        }
    })

    loadTheme('dark')
</script>

<svelte:window
    onkeydown={e => onKey(e, true)}
    onkeyup={e => onKey(e, false)}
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
        <span class="me-auto text-muted small">
            {sessionInfo?.targetName ?? ''}
        </span>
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

    {#if transferToast}
        <div class="transfer-toast-container" role="status" aria-live="polite">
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

    <div
        bind:this={viewportArea}
        class="viewport-area flex-grow-1 d-flex align-items-center justify-content-center position-relative"
    >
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

    .transfer-toast-container {
        position: fixed;
        top: 68px;
        right: 20px;
        z-index: 1050;
        max-width: 420px;
    }

    .viewport-area {
        overflow: auto;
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
