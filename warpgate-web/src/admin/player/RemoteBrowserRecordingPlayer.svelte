<script lang="ts">
    import {
        faChevronDown,
        faChevronUp,
        faExclamationTriangle,
        faGlobe,
        faShieldHalved,
    } from '@fortawesome/free-solid-svg-icons'
    import { Alert, Badge, Spinner } from '@sveltestrap/sveltestrap'
    import { type Recording, RecordingKind } from 'admin/lib/api'
    import { base64ToBytes, ensureCanvasSize } from 'common/desktopCanvas'
    import type { Click } from 'common/desktopInput'
    import formatDuration from 'format-duration'
    import { onDestroy, onMount } from 'svelte'
    import Fa from 'svelte-fa'
    import PlayerToolbar from './PlayerToolbar.svelte'
    import { PlaybackController } from './playbackController'
    import { fetchNdjson, type Keyframe } from './rangeStream'

    export let recording: Recording

    const CLICK_ANIM_S = 0.6
    const GAP_BANNER_WINDOW_S = 2.0
    const HEATMAP_BUCKETS = 200
    const DECODE_DRAIN_TIMEOUT_MS = 250

    const DATA_URL = `/@warpgate/admin/api/recordings/${recording.id}/data`
    const INDEX_URL = `/@warpgate/admin/api/recordings/${recording.id}/index`
    const wsProto = location.protocol === 'https:' ? 'wss:' : 'ws:'
    const STREAM_URL = `${wsProto}//${location.host}/@warpgate/admin/api/recordings/${recording.id}/stream`

    type RbiDataItem =
        | { type: 'resize'; time: number; width: number; height: number }
        | {
              type: 'h264_frame'
              time: number
              width: number
              height: number
              keyframe: boolean
              timestamp_ms: number
              data: string
          }
        | {
              type: 'image_frame'
              time: number
              width: number
              height: number
              format: string
              data: string
          }
        | { type: 'navigation'; time: number; url: string }
        | { type: 'policy_event'; time: number; event: string; detail: string }
        | {
              type: 'pointer_input'
              time: number
              x: number
              y: number
              buttons: number
          }
        | {
              type: 'recording_gap'
              time: number
              dropped_frames: number
              reason: string
          }

    type RbiIndexLine =
        | { type: 'keyframe'; time: number; offset: number }
        | { type: 'resize'; time: number; width: number; height: number }
        | { type: 'input'; time: number }
        | { type: 'event'; time: number; kind: string; label: string }
        | { type: 'end'; time: number }

    type TimelineEvent = {
        key: string
        time: number
        kind: string
        label: string
        category: 'navigation' | 'policy' | 'gap'
    }

    type MetadataShape = {
        type?: string
        target_name?: string
        target_host?: string
        initial_width?: number
        initial_height?: number
    }

    let rootElement: HTMLDivElement | undefined
    let canvas: HTMLCanvasElement | undefined
    let ctx: CanvasRenderingContext2D | null = null

    let heatmap: number[] = []
    let timelineEvents: TimelineEvent[] = []
    const timelineKeys = new Set<string>()
    let timelineOpen = true
    let timelineFilter: 'all' | 'navigation' | 'security' = 'all'

    let clicks: Click[] = []
    let prevButtons = 0
    let canvasW = 0
    let canvasH = 0

    let h264WebCodecsSupported = false
    let sawH264Frame = false
    let decoderErrorCount = 0
    let videoDecoder: VideoDecoder | null = null
    let decoderWidth = 0
    let decoderHeight = 0
    let decoderEpoch = 0
    let awaitingH264Keyframe = true
    let queueWaiters: (() => void)[] = []
    let imagePaintChain: Promise<void> = Promise.resolve()

    let seekInputValue = 0
    let loading = true
    let targetLabel = ''

    function classifyEvent(kind: string): 'navigation' | 'policy' | 'gap' {
        if (kind === 'navigation') {
            return 'navigation'
        }
        if (kind === 'recording_gap') {
            return 'gap'
        }
        return 'policy'
    }

    function addTimelineEvent(time: number, kind: string, label: string) {
        const key = `${Math.round(time * 1000)}|${kind}|${label}`
        if (timelineKeys.has(key)) {
            return
        }
        timelineKeys.add(key)
        const next: TimelineEvent = {
            key,
            time,
            kind,
            label,
            category: classifyEvent(kind),
        }
        timelineEvents = [...timelineEvents, next].sort(
            (a, b) => a.time - b.time,
        )
    }

    function parseMetadata(raw: string): MetadataShape {
        try {
            const parsed = JSON.parse(raw) as unknown
            if (parsed && typeof parsed === 'object') {
                return parsed as MetadataShape
            }
        } catch {
            // ignore malformed metadata
        }
        return {}
    }

    async function probeH264WebCodecs(): Promise<boolean> {
        if (
            typeof VideoDecoder === 'undefined' ||
            typeof EncodedVideoChunk === 'undefined' ||
            !window.isSecureContext
        ) {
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

    function notifyQueueWaiters() {
        if (videoDecoder && videoDecoder.decodeQueueSize > 0) {
            return
        }
        const waiters = queueWaiters
        queueWaiters = []
        for (const resolve of waiters) {
            resolve()
        }
    }

    function closeDecoder() {
        decoderEpoch += 1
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
        awaitingH264Keyframe = true
        notifyQueueWaiters()
    }

    function handleDecoderError() {
        decoderErrorCount += 1
        closeDecoder()
    }

    function decodeH264Frame(
        item: Extract<RbiDataItem, { type: 'h264_frame' }>,
    ) {
        if (
            !h264WebCodecsSupported ||
            typeof VideoDecoder === 'undefined' ||
            typeof EncodedVideoChunk === 'undefined'
        ) {
            return
        }
        if (awaitingH264Keyframe && !item.keyframe) {
            return
        }
        try {
            const needsRecreate =
                !videoDecoder ||
                videoDecoder.state === 'closed' ||
                (videoDecoder.state === 'configured' &&
                    (decoderWidth !== item.width ||
                        decoderHeight !== item.height))

            if (needsRecreate) {
                if (!item.keyframe) {
                    return
                }
                closeDecoder()
                const myEpoch = decoderEpoch
                videoDecoder = new VideoDecoder({
                    output: (frame: VideoFrame) => {
                        try {
                            if (myEpoch !== decoderEpoch || !canvas || !ctx) {
                                return
                            }
                            const w =
                                frame.displayWidth ||
                                frame.codedWidth ||
                                item.width
                            const h =
                                frame.displayHeight ||
                                frame.codedHeight ||
                                item.height
                            ensureCanvasSize(canvas, w, h)
                            ctx.drawImage(frame, 0, 0, w, h)
                            canvasW = w
                            canvasH = h
                        } finally {
                            frame.close()
                            notifyQueueWaiters()
                        }
                    },
                    error: () => {
                        if (myEpoch === decoderEpoch) {
                            handleDecoderError()
                        }
                    },
                })
                videoDecoder.ondequeue = () => {
                    if (myEpoch === decoderEpoch) {
                        notifyQueueWaiters()
                    }
                }
                videoDecoder.configure({
                    codec: 'avc1.42E01F',
                    codedWidth: item.width,
                    codedHeight: item.height,
                    optimizeForLatency: true,
                })
                decoderWidth = item.width
                decoderHeight = item.height
            }

            if (videoDecoder?.state !== 'configured') {
                return
            }

            if (item.keyframe) {
                awaitingH264Keyframe = false
            }

            const bytes = base64ToBytes(item.data)
            const chunk = new EncodedVideoChunk({
                type: item.keyframe ? 'key' : 'delta',
                timestamp: item.timestamp_ms * 1000,
                data: bytes,
            })
            videoDecoder.decode(chunk)
        } catch {
            handleDecoderError()
        }
    }

    function paintImageFrame(
        item: Extract<RbiDataItem, { type: 'image_frame' }>,
    ): Promise<void> {
        const mime = item.format === 'webp' ? 'image/webp' : 'image/jpeg'
        const run = async () => {
            if (!canvas || !ctx) {
                return
            }
            const bitmap = await createImageBitmap(
                new Blob([base64ToBytes(item.data)], { type: mime }),
            ).catch(() => null)
            if (!bitmap) {
                return
            }
            try {
                const w = bitmap.width || item.width
                const h = bitmap.height || item.height
                ensureCanvasSize(canvas, w, h)
                ctx.drawImage(bitmap, 0, 0, w, h)
                canvasW = w
                canvasH = h
            } finally {
                bitmap.close()
            }
        }
        const next = imagePaintChain.then(run)
        imagePaintChain = next.catch(() => undefined)
        return next
    }

    function waitForDecoderDrain(): Promise<void> {
        if (
            videoDecoder?.state !== 'configured' ||
            videoDecoder.decodeQueueSize === 0
        ) {
            return Promise.resolve()
        }
        return new Promise<void>(resolve => {
            let done = false
            const finish = () => {
                if (done) {
                    return
                }
                done = true
                clearTimeout(timer)
                resolve()
            }
            const timer = setTimeout(finish, DECODE_DRAIN_TIMEOUT_MS)
            queueWaiters.push(finish)
        })
    }

    function recordPointer(
        item: Extract<RbiDataItem, { type: 'pointer_input' }>,
    ) {
        const pressed = item.buttons & ~prevButtons
        prevButtons = item.buttons
        if (pressed) {
            clicks = [...clicks, { time: item.time, x: item.x, y: item.y }]
        }
    }

    async function applyItem(item: RbiDataItem) {
        switch (item.type) {
            case 'h264_frame':
                sawH264Frame = true
                decodeH264Frame(item)
                break
            case 'image_frame':
                await paintImageFrame(item)
                break
            case 'resize':
                if (!sawH264Frame && canvas && ctx) {
                    ensureCanvasSize(canvas, item.width, item.height)
                    canvasW = canvas.width
                    canvasH = canvas.height
                }
                break
            case 'pointer_input':
                recordPointer(item)
                break
            case 'navigation':
                addTimelineEvent(item.time, 'navigation', item.url)
                break
            case 'policy_event':
                addTimelineEvent(item.time, item.event, item.detail)
                break
            case 'recording_gap':
                addTimelineEvent(
                    item.time,
                    'recording_gap',
                    `Dropped ${item.dropped_frames} frames (${item.reason})`,
                )
                break
        }
    }

    const player = new PlaybackController<RbiDataItem>(
        { data: DATA_URL, stream: STREAM_URL },
        {
            reset: (_kf: Keyframe) => {
                closeDecoder()
                clicks = []
                prevButtons = 0
            },
            apply: applyItem,
            applyLive: applyItem,
            // Never call videoDecoder.flush() between playback steps: W3C WebCodecs
            // sets [[key chunk required]] = true after flush(), which breaks the next
            // delta frame. Wait boundedly for decodeQueueSize === 0 instead.
            flush: async () => {
                await imagePaintChain
                await waitForDecoderDrain()
            },
        },
    )

    const { mode, timestamp, duration, seekPercent, sessionIsLive } = player
    $: seekInputValue = $seekPercent

    $: activeClicks = clicks.filter(
        c => c.time <= $timestamp && c.time > $timestamp - CLICK_ANIM_S,
    )

    $: currentUrl = (() => {
        let latest = ''
        for (const ev of timelineEvents) {
            if (ev.time > $timestamp) {
                break
            }
            if (ev.kind === 'navigation') {
                latest = ev.label
            }
        }
        return latest
    })()

    $: activeGap = timelineEvents.find(
        ev =>
            ev.category === 'gap' &&
            ev.time <= $timestamp &&
            $timestamp - ev.time <= GAP_BANNER_WINDOW_S,
    )

    $: markers =
        $duration > 0
            ? timelineEvents.map(ev => ({
                  percent: (100 * ev.time) / $duration,
                  kind: ev.category,
                  title: `${formatDuration(ev.time * 1000, { leading: true })} · ${ev.kind}: ${ev.label}`,
              }))
            : []

    $: filteredTimeline = timelineEvents.filter(ev => {
        if (timelineFilter === 'navigation') {
            return ev.category === 'navigation'
        }
        if (timelineFilter === 'security') {
            return ev.category !== 'navigation'
        }
        return true
    })

    function computeHeatmap(times: number[], total: number): number[] {
        const buckets = new Array<number>(HEATMAP_BUCKETS).fill(0)
        if (total <= 0) {
            return buckets
        }
        for (const time of times) {
            const i = Math.min(
                HEATMAP_BUCKETS - 1,
                Math.max(0, Math.floor((HEATMAP_BUCKETS * time) / total)),
            )
            buckets[i] = (buckets[i] ?? 0) + 1
        }
        const max = Math.max(1, ...buckets)
        return buckets.map(c => Math.sqrt(c / max))
    }

    function eventBadgeColor(ev: TimelineEvent): string {
        switch (ev.category) {
            case 'navigation':
                return 'info'
            case 'gap':
                return 'warning'
            case 'policy':
                return 'danger'
        }
    }

    function toggleFullscreen() {
        if (document.fullscreenElement) {
            document.exitFullscreen()
        } else {
            rootElement?.requestFullscreen()
        }
    }

    onDestroy(() => {
        closeDecoder()
        player.destroy()
    })

    onMount(async () => {
        if (recording.kind !== RecordingKind.RemoteBrowser) {
            throw new Error('Invalid recording type')
        }
        ctx = canvas?.getContext('2d') ?? null
        h264WebCodecsSupported = await probeH264WebCodecs()

        const meta = parseMetadata(recording.metadata)
        targetLabel = meta.target_host
            ? `${meta.target_name ?? 'RBI'} (${meta.target_host})`
            : (meta.target_name ?? '')
        if (meta.initial_width && meta.initial_height && canvas && ctx) {
            ensureCanvasSize(canvas, meta.initial_width, meta.initial_height)
            canvasW = canvas.width
            canvasH = canvas.height
        }

        const keyframes: Keyframe[] = []
        const inputTimes: number[] = []
        let total = 0
        let firstResize: { width: number; height: number } | null = null
        for (const entry of await fetchNdjson<RbiIndexLine>(INDEX_URL)) {
            total = Math.max(total, entry.time)
            switch (entry.type) {
                case 'keyframe':
                    keyframes.push({ time: entry.time, offset: entry.offset })
                    break
                case 'resize':
                    firstResize ??= { width: entry.width, height: entry.height }
                    break
                case 'input':
                    inputTimes.push(entry.time)
                    break
                case 'event':
                    addTimelineEvent(entry.time, entry.kind, entry.label)
                    break
                case 'end':
                    total = entry.time
                    break
            }
        }
        player.setIndex(keyframes, total)
        heatmap = computeHeatmap(inputTimes, total)
        if (firstResize && canvas && ctx) {
            ensureCanvasSize(canvas, firstResize.width, firstResize.height)
            canvasW = canvas.width
            canvasH = canvas.height
        }

        await player.paintInitial()
        player.start()
        loading = false
    })
</script>

<div class="rbi-player-wrapper">
    <div class="root" bind:this={rootElement}>
        <div class="nav-strip">
            <Fa icon={faGlobe} class="text-info me-2" />
            <span class="url-text" title={currentUrl || targetLabel}>
                {currentUrl || targetLabel || 'Remote browser session'}
            </span>
            {#if activeGap}
                <Badge color="warning" class="ms-2 flex-shrink-0">
                    <Fa icon={faExclamationTriangle} class="me-1" />
                    {activeGap.label}
                </Badge>
            {/if}
            {#if decoderErrorCount > 0}
                <Badge color="secondary" class="ms-2 flex-shrink-0">
                    Resyncing H.264 stream
                </Badge>
            {/if}
        </div>

        {#if sawH264Frame && !h264WebCodecsSupported}
            <Alert color="warning" class="m-3 mb-0">
                This recording uses H.264 video (WRBI v2), which requires a
                browser with WebCodecs <code>VideoDecoder</code> support over
                HTTPS (Chromium, Edge, Safari, or recent Firefox). The
                navigation and security event timeline below remains available.
            </Alert>
        {/if}

        {#if loading}
            <Spinner color="primary" />
        {/if}

        <div class="stage-container" class:invisible={loading}>
            <div class="stage">
                <!-- svelte-ignore a11y-no-interactive-element-to-noninteractive-role -->
                <canvas
                    bind:this={canvas}
                    on:click={() => player.togglePlaying()}
                    role="img"
                ></canvas>

                <div class="click-layer">
                    {#each activeClicks as click (click)}
                        {@const progress =
                            ($timestamp - click.time) / CLICK_ANIM_S}
                        <span
                            class="click-ring"
                            style="left: {canvasW
                                ? (100 * click.x) / canvasW
                                : 0}%;
                                   top: {canvasH
                                ? (100 * click.y) / canvasH
                                : 0}%;
                                   transform: translate(-50%, -50%) scale({0.4 +
                                progress});
                                   opacity: {1 - progress};"
                        ></span>
                    {/each}
                </div>
            </div>
        </div>

        <PlayerToolbar
            playing={$mode !== 'paused'}
            timestamp={$timestamp}
            {heatmap}
            {markers}
            bind:seekInputValue
            hidden={loading}
            isLive={$sessionIsLive === true}
            liveActive={$mode === 'live'}
            onTogglePlaying={() => player.togglePlaying()}
            onToggleFullscreen={toggleFullscreen}
            onGoLive={() => player.goLive()}
            onSeek={pct => player.scrub(($duration * pct) / 100)}
        />
    </div>

    <div class="timeline-panel mt-3">
        <div class="timeline-header">
            <button
                type="button"
                class="btn btn-sm btn-link text-decoration-none p-0 d-flex align-items-center gap-2"
                on:click={() => (timelineOpen = !timelineOpen)}
            >
                <Fa icon={faShieldHalved} />
                <span>Navigation & Security Timeline</span>
                <Badge color="secondary">{timelineEvents.length}</Badge>
                <Fa icon={timelineOpen ? faChevronUp : faChevronDown} />
            </button>

            {#if timelineOpen}
                <fieldset class="btn-group btn-group-sm border-0 p-0 m-0">
                    <button
                        type="button"
                        class="btn {timelineFilter === 'all'
                            ? 'btn-primary'
                            : 'btn-outline-secondary'}"
                        on:click={() => (timelineFilter = 'all')}
                    >
                        All
                    </button>
                    <button
                        type="button"
                        class="btn {timelineFilter === 'navigation'
                            ? 'btn-primary'
                            : 'btn-outline-secondary'}"
                        on:click={() => (timelineFilter = 'navigation')}
                    >
                        Navigation
                    </button>
                    <button
                        type="button"
                        class="btn {timelineFilter === 'security'
                            ? 'btn-primary'
                            : 'btn-outline-secondary'}"
                        on:click={() => (timelineFilter = 'security')}
                    >
                        Security
                    </button>
                </fieldset>
            {/if}
        </div>

        {#if timelineOpen}
            <div class="timeline-list">
                {#if filteredTimeline.length === 0}
                    <div class="text-muted small p-3">
                        No timeline events recorded yet.
                    </div>
                {:else}
                    {#each filteredTimeline as ev (ev.key)}
                        <button
                            type="button"
                            class="timeline-row"
                            on:click={() => player.scrub(ev.time)}
                        >
                            <code class="ts">
                                {formatDuration(ev.time * 1000, {
                                    leading: true,
                                })}
                            </code>
                            <Badge color={eventBadgeColor(ev)}>
                                {ev.kind}
                            </Badge>
                            <span class="label text-truncate" title={ev.label}>
                                {ev.label}
                            </span>
                        </button>
                    {/each}
                {/if}
            </div>
        {/if}
    </div>
</div>

<style lang="scss">
    $min-height: 300px;

    .rbi-player-wrapper {
        display: flex;
        flex-direction: column;
        flex: 1 0 0;
        min-height: 0;
    }

    .root {
        border-radius: 5px;
        overflow: hidden;
        position: relative;
        contain: content;
        display: flex;
        flex-direction: column;
        background: #262626;
        border: 1px solid #ffffff1a;
        flex: 1 0 0;
        min-height: $min-height;
    }

    .nav-strip {
        display: flex;
        align-items: center;
        padding: 0.4rem 0.75rem;
        background: #1c1c1c;
        border-bottom: 1px solid #ffffff14;
        color: #ddd;
        font-size: 0.8rem;
        min-height: 34px;
    }

    .url-text {
        font-family: var(--bs-font-monospace, monospace);
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
        flex: 1 1 auto;
    }

    .stage-container {
        margin: auto;
        max-width: 100%;
        overflow: auto;
        display: flex;
        flex-direction: column;
        flex-grow: 1;
        align-content: center;
        align-items: center;
        justify-content: center;
    }

    .stage {
        position: relative;
        display: inline-block;
        max-width: 100%;
        max-height: 100%;
        flex: 1 0 0;
    }

    canvas {
        display: block;
        max-width: 100%;
        max-height: 100%;
        cursor: pointer;
    }

    .click-layer {
        position: absolute;
        inset: 0;
        pointer-events: none;
    }

    .click-ring {
        position: absolute;
        width: 44px;
        height: 44px;
        margin: 0;
        border: 2px solid rgba(255, 255, 255, 0.9);
        border-radius: 50%;
        box-shadow: 0 0 6px rgba(0, 0, 0, 0.6);
    }

    .timeline-panel {
        border: 1px solid rgba(255, 255, 255, 0.12);
        border-radius: 5px;
        background: rgba(0, 0, 0, 0.15);
    }

    .timeline-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 0.5rem 0.75rem;
        border-bottom: 1px solid rgba(255, 255, 255, 0.08);
    }

    .timeline-list {
        max-height: 240px;
        overflow-y: auto;
        display: flex;
        flex-direction: column;
    }

    .timeline-row {
        display: flex;
        align-items: center;
        gap: 0.6rem;
        width: 100%;
        border: 0;
        border-bottom: 1px solid rgba(255, 255, 255, 0.05);
        background: transparent;
        color: inherit;
        text-align: left;
        padding: 0.4rem 0.75rem;
        font-size: 0.85rem;

        &:hover {
            background: rgba(255, 255, 255, 0.06);
        }
    }

    .ts {
        flex: none;
        font-size: 0.75rem;
        opacity: 0.8;
    }

    .label {
        flex: 1 1 auto;
        font-family: var(--bs-font-monospace, monospace);
        font-size: 0.8rem;
    }

    :global(.spinner-border) {
        position: absolute;
        left: 50%;
        top: 50%;
        margin: -12px 0 0 -12px;
        z-index: 1;
    }
</style>
