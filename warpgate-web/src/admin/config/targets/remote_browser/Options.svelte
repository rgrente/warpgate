<script lang="ts">
    import { faPlus, faTrash } from '@fortawesome/free-solid-svg-icons'
    import { Button, FormGroup, Input } from '@sveltestrap/sveltestrap'
    import {
        api,
        RemoteBrowserClipboardMode,
        type RemoteBrowserHttpAuth,
        type TargetOptionsTargetRemoteBrowserOptions,
        TlsMode,
    } from 'admin/lib/api'
    import Section from 'admin/lib/Section.svelte'
    import { adminPermissions } from 'admin/lib/store'
    import InfoBox from 'common/InfoBox.svelte'
    import SecretRefInput from 'common/SecretRefInput.svelte'
    import Fa from 'svelte-fa'
    import TlsConfiguration from '../../../TlsConfiguration.svelte'

    interface Props {
        id: string
        name: string
        options: TargetOptionsTargetRemoteBrowserOptions
    }

    let { id, name, options = $bindable() }: Props = $props()

    let newOrigin = $state('')
    let newMimeType = $state('')
    let icapProfiles: string[] = $state([])

    const MAX_EGRESS_HEADERS = 16
    const COMMON_MIME_TYPES = [
        'application/pdf',
        'text/plain',
        'text/csv',
        'application/json',
        'image/png',
        'image/jpeg',
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    ]

    $effect(() => {
        void api
            .getRbiIcapProfiles()
            .then(profiles => {
                icapProfiles = profiles
            })
            .catch(() => {
                icapProfiles = []
            })
    })

    $effect(() => {
        if (!options.tls) {
            options.tls = {
                mode: TlsMode.Required,
                verify: true,
            }
        }
        if (!options.transferPolicy) {
            options.transferPolicy = {
                clipboard: RemoteBrowserClipboardMode.Disabled,
                upload: false,
                download: false,
                print: false,
                fileTransfer: {
                    maxFileSizeBytes: 25 * 1024 * 1024,
                    maxSessionTotalBytes: 100 * 1024 * 1024,
                    maxFilesPerSession: 20,
                    allowedMimeTypes: [],
                },
            }
        } else if (!options.transferPolicy.fileTransfer) {
            options.transferPolicy.fileTransfer = {
                maxFileSizeBytes: 25 * 1024 * 1024,
                maxSessionTotalBytes: 100 * 1024 * 1024,
                maxFilesPerSession: 20,
                allowedMimeTypes: [],
            }
        }
        if (!options.egressAuth) {
            options.egressAuth = {
                http: { kind: 'None' },
            }
        }
    })

    function addMimeType(raw?: string) {
        const candidate = (raw ?? newMimeType).trim().toLowerCase()
        if (
            !candidate ||
            candidate.includes('*') ||
            !options.transferPolicy?.fileTransfer
        ) {
            return
        }
        const existing =
            options.transferPolicy.fileTransfer.allowedMimeTypes ?? []
        if (!existing.includes(candidate)) {
            options.transferPolicy.fileTransfer.allowedMimeTypes = [
                ...existing,
                candidate,
            ]
        }
        if (!raw) {
            newMimeType = ''
        }
    }

    function removeMimeType(index: number) {
        if (!options.transferPolicy?.fileTransfer) {
            return
        }
        options.transferPolicy.fileTransfer.allowedMimeTypes = (
            options.transferPolicy.fileTransfer.allowedMimeTypes ?? []
        ).filter((_, idx) => idx !== index)
    }

    let egressAuthConfigured = $derived(
        Boolean(
            options.egressAuth &&
                (options.egressAuth.http.kind !== 'None' ||
                    options.egressAuth.clientCertificate !== undefined),
        ),
    )

    let targetUrlIsHttps = $derived(
        (options.url ?? '').trim().toLowerCase().startsWith('https://'),
    )

    let tlsIsDisabled = $derived(options.tls?.mode === TlsMode.Disabled)

    function setHttpAuthKind(kind: RemoteBrowserHttpAuth['kind']) {
        if (!options.egressAuth) {
            options.egressAuth = { http: { kind: 'None' } }
        }
        if (options.egressAuth.http.kind === kind) {
            return
        }
        if (kind === 'None') {
            options.egressAuth.http = { kind: 'None' }
        } else if (kind === 'Basic') {
            options.egressAuth.http = {
                kind: 'Basic',
                username: '',
                password: '',
            }
        } else if (kind === 'Bearer') {
            options.egressAuth.http = {
                kind: 'Bearer',
                token: '',
            }
        } else {
            options.egressAuth.http = {
                kind: 'Headers',
                headers: [{ name: '', value: '' }],
            }
        }
    }

    function addInjectedHeader() {
        if (options.egressAuth?.http.kind !== 'Headers') {
            return
        }
        const current = options.egressAuth.http.headers
        if (current.length >= MAX_EGRESS_HEADERS) {
            return
        }
        options.egressAuth.http.headers = [...current, { name: '', value: '' }]
    }

    function removeInjectedHeader(index: number) {
        if (options.egressAuth?.http.kind !== 'Headers') {
            return
        }
        options.egressAuth.http.headers =
            options.egressAuth.http.headers.filter((_, idx) => idx !== index)
    }

    function toggleClientCertificate() {
        if (!options.egressAuth) {
            options.egressAuth = { http: { kind: 'None' } }
        }
        if (options.egressAuth.clientCertificate) {
            options.egressAuth.clientCertificate = undefined
        } else {
            options.egressAuth.clientCertificate = {
                certificate: '',
                privateKey: '',
            }
        }
    }

    function addOrigin() {
        const trimmed = newOrigin.trim()
        if (!trimmed) {
            return
        }
        const existing = options.allowedOrigins ?? []
        if (!existing.includes(trimmed)) {
            options.allowedOrigins = [...existing, trimmed]
        }
        newOrigin = ''
    }

    function removeOrigin(index: number) {
        options.allowedOrigins = (options.allowedOrigins ?? []).filter(
            (_, idx) => idx !== index,
        )
    }

    function parseOptionalInt(
        value: string,
        min: number,
        max?: number,
    ): number | undefined {
        const parsed = Number.parseInt(value, 10)
        if (Number.isNaN(parsed)) {
            return undefined
        }
        const clampedMin = Math.max(min, parsed)
        return max !== undefined ? Math.min(max, clampedMin) : clampedMin
    }

    function updateViewportWidth(value: string) {
        const width = parseOptionalInt(value, 320, 7680)
        if (width === undefined) {
            return
        }
        options.sessionLimits = {
            ...options.sessionLimits,
            viewportMax: {
                width,
                height: options.sessionLimits?.viewportMax?.height ?? 1080,
            },
        }
    }

    function updateViewportHeight(value: string) {
        const height = parseOptionalInt(value, 240, 4320)
        if (height === undefined) {
            return
        }
        options.sessionLimits = {
            ...options.sessionLimits,
            viewportMax: {
                width: options.sessionLimits?.viewportMax?.width ?? 1920,
                height,
            },
        }
    }
</script>

<Section title="Connection" id="connection">
    <FormGroup floating label="Target URL">
        <input
            class="form-control"
            type="url"
            placeholder="https://app.internal.example.com"
            bind:value={options.url}
        >
        <small class="form-text text-muted">
            Initial URL loaded inside the isolated remote browser. Its origin is
            automatically allowed by the host egress proxy.
        </small>
    </FormGroup>

    {#if options.tls}
        <TlsConfiguration bind:value={options.tls} allowCustomCa={true} />
    {/if}
</Section>

<Section title="Egress policy" id="egress-policy">
    <div class="mb-3">
        <label class="form-label" for="rbi-add-origin">
            Additional allowed origins
        </label>
        <div class="input-group mb-2">
            <input
                id="rbi-add-origin"
                class="form-control"
                type="text"
                placeholder="https://idp.example.com"
                bind:value={newOrigin}
                onkeydown={e => {
                    if (e.key === 'Enter') {
                        e.preventDefault()
                        addOrigin()
                    }
                }}
            >
            <Button type="button" color="secondary" outline onclick={addOrigin}>
                <Fa icon={faPlus} fw />
                Add
            </Button>
        </div>
        <small class="form-text text-muted d-block mb-2">
            Exact origins (<code>scheme://host[:port]</code>) required for SSO
            identity providers or static assets. All other destinations are
            blocked by the host egress proxy.
        </small>

        {#if (options.allowedOrigins ?? []).length > 0}
            <div class="list-group list-group-flush mb-2">
                {#each options.allowedOrigins ?? [] as origin, i (origin)}
                    <div
                        class="list-group-item d-flex align-items-center justify-content-between py-2 px-0"
                    >
                        <code>{origin}</code>
                        <Button
                            type="button"
                            color="link"
                            size="sm"
                            class="text-danger p-0"
                            aria-label={`Remove ${origin}`}
                            onclick={() => removeOrigin(i)}
                        >
                            <Fa icon={faTrash} fw />
                        </Button>
                    </div>
                {/each}
            </div>
        {/if}
    </div>

    <label for="allowPrivateEgress" class="d-flex align-items-center mb-2">
        <Input
            id="allowPrivateEgress"
            class="mb-0 me-2"
            type="switch"
            checked={options.allowPrivateEgress ?? false}
            on:change={() => {
                options.allowPrivateEgress = !options.allowPrivateEgress
            }}
        />
        <div>Allow egress to private RFC1918 / ULA networks</div>
    </label>
    <InfoBox variant="warning">
        Loopback, link-local, metadata (<code>169.254.169.254</code>), and host
        management addresses remain unconditionally blocked even when private
        egress is enabled.
    </InfoBox>
</Section>

<Section title="Egress authentication" id="egress-authentication">
    {#if options.egressAuth}
        {@const egressAuth = options.egressAuth}
        <InfoBox>
            HTTP credentials and upstream mTLS client certificates are injected
            exclusively by Warpgate's host-side egress proxy on the exact target
            origin over HTTPS and are never exposed to the operator browser,
            broker, or guest microVM.
        </InfoBox>

        {#if egressAuthConfigured && (!targetUrlIsHttps || tlsIsDisabled)}
            <InfoBox variant="warning">
                Egress authentication requires an <code>https://</code> Target
                URL and TLS must not be disabled.
            </InfoBox>
        {/if}

        <FormGroup floating label="HTTP authentication">
            <select
                class="form-control"
                disabled={!$adminPermissions.targetsEdit}
                value={egressAuth.http.kind}
                onchange={e =>
                    setHttpAuthKind(
                        e.currentTarget.value as RemoteBrowserHttpAuth['kind'],
                    )}
            >
                <option value="None">None</option>
                <option value="Basic">HTTP Basic</option>
                <option value="Bearer">Bearer token</option>
                <option value="Headers">Custom headers</option>
            </select>
        </FormGroup>

        {#if options.egressAuth.http.kind === 'Basic'}
            <FormGroup floating label="Username">
                <input
                    class="form-control"
                    type="text"
                    autocomplete="off"
                    disabled={!$adminPermissions.targetsEdit}
                    bind:value={options.egressAuth.http.username}
                >
            </FormGroup>
            <SecretRefInput
                bind:value={options.egressAuth.http.password}
                inlineLabel="Password"
                disabled={!$adminPermissions.targetsEdit}
                intendedUsage={{ kind: 'Target', id, name }}
            />
        {:else if options.egressAuth.http.kind === 'Bearer'}
            <SecretRefInput
                bind:value={options.egressAuth.http.token}
                inlineLabel="Bearer token"
                disabled={!$adminPermissions.targetsEdit}
                intendedUsage={{ kind: 'Target', id, name }}
            />
        {:else if options.egressAuth.http.kind === 'Headers'}
            <div class="mb-3">
                {#each options.egressAuth.http.headers as header, i (i)}
                    <div class="d-flex align-items-start gap-2 mb-2">
                        <FormGroup
                            floating
                            label="Header name"
                            class="flex-shrink-0"
                            style="width: 14rem;"
                        >
                            <input
                                class="form-control font-monospace"
                                type="text"
                                placeholder="X-Api-Key"
                                autocomplete="off"
                                disabled={!$adminPermissions.targetsEdit}
                                bind:value={header.name}
                            >
                        </FormGroup>
                        <SecretRefInput
                            bind:value={header.value}
                            inlineLabel="Header value"
                            disabled={!$adminPermissions.targetsEdit}
                            intendedUsage={{ kind: 'Target', id, name }}
                        />
                        <Button
                            type="button"
                            color="link"
                            class="text-danger px-1 mt-2"
                            aria-label="Remove header"
                            disabled={!$adminPermissions.targetsEdit ||
                                options.egressAuth.http.headers.length <= 1}
                            onclick={() => removeInjectedHeader(i)}
                        >
                            <Fa icon={faTrash} fw />
                        </Button>
                    </div>
                {/each}
                <Button
                    type="button"
                    color="secondary"
                    outline
                    size="sm"
                    disabled={!$adminPermissions.targetsEdit ||
                        options.egressAuth.http.headers.length >=
                            MAX_EGRESS_HEADERS}
                    onclick={addInjectedHeader}
                >
                    <Fa icon={faPlus} fw />
                    Add header
                </Button>
                <small class="form-text text-muted d-block mt-1">
                    Between 1 and {MAX_EGRESS_HEADERS} unique header names
                    (case-insensitive). Hop-by-hop, framing, and routing headers
                    are forbidden.
                </small>
            </div>
        {/if}

        <label for="rbiEnableMtls" class="d-flex align-items-center mb-3 mt-2">
            <Input
                id="rbiEnableMtls"
                class="mb-0 me-2"
                type="switch"
                disabled={!$adminPermissions.targetsEdit}
                checked={options.egressAuth.clientCertificate !== undefined}
                on:change={toggleClientCertificate}
            />
            <div>Upstream mTLS client certificate</div>
        </label>

        {#if options.egressAuth.clientCertificate}
            <FormGroup floating label="Client certificate (PEM)">
                <textarea
                    class="form-control font-monospace"
                    style="height: 12rem;"
                    placeholder="-----BEGIN CERTIFICATE-----"
                    disabled={!$adminPermissions.targetsEdit}
                    bind:value={options.egressAuth.clientCertificate
                        .certificate}
                ></textarea>
                <small class="form-text text-muted">
                    X.509 leaf certificate (and optional intermediate chain) in
                    PEM format. Do not paste the private key here.
                </small>
            </FormGroup>
            <SecretRefInput
                bind:value={options.egressAuth.clientCertificate.privateKey}
                inlineLabel="Client private key (PEM)"
                multiline={true}
                placeholder="-----BEGIN PRIVATE KEY-----"
                disabled={!$adminPermissions.targetsEdit}
                intendedUsage={{ kind: 'Target', id, name }}
            />
        {/if}
    {/if}
</Section>

<Section title="Transfer policy" id="transfer-policy">
    {#if options.transferPolicy}
        {@const transferPolicy = options.transferPolicy}
        <FormGroup floating label="Clipboard">
            <select
                class="form-control"
                bind:value={options.transferPolicy.clipboard}
            >
                <option value={RemoteBrowserClipboardMode.Disabled}>
                    Disabled
                </option>
                <option value={RemoteBrowserClipboardMode.CopyOnly}>
                    Copy only
                </option>
                <option value={RemoteBrowserClipboardMode.PasteOnly}>
                    Paste only
                </option>
                <option value={RemoteBrowserClipboardMode.Bidirectional}>
                    Bidirectional
                </option>
            </select>
        </FormGroup>

        <label for="rbiAllowUpload" class="d-flex align-items-center mb-2">
            <Input
                id="rbiAllowUpload"
                class="mb-0 me-2"
                type="switch"
                checked={transferPolicy.upload ?? false}
                on:change={() => {
                    if (options.transferPolicy) {
                        options.transferPolicy.upload =
                            !options.transferPolicy.upload
                    }
                }}
            />
            <div>Allow file uploads</div>
        </label>

        <label for="rbiAllowDownload" class="d-flex align-items-center mb-2">
            <Input
                id="rbiAllowDownload"
                class="mb-0 me-2"
                type="switch"
                checked={transferPolicy.download ?? false}
                on:change={() => {
                    if (options.transferPolicy) {
                        options.transferPolicy.download =
                            !options.transferPolicy.download
                    }
                }}
            />
            <div>Allow file downloads</div>
        </label>

        <label for="rbiAllowPrint" class="d-flex align-items-center mb-2">
            <Input
                id="rbiAllowPrint"
                class="mb-0 me-2"
                type="switch"
                checked={transferPolicy.print ?? false}
                on:change={() => {
                    if (options.transferPolicy) {
                        options.transferPolicy.print =
                            !options.transferPolicy.print
                    }
                }}
            />
            <div>Allow printing</div>
        </label>

        {#if (transferPolicy.upload || transferPolicy.download) &&
            options.transferPolicy.fileTransfer}
            {@const ft = options.transferPolicy.fileTransfer}
            <hr class="my-3">
            <h6 class="mb-2">Controlled file transfer sas</h6>
            <InfoBox>
                All uploaded and downloaded files traverse Warpgate's isolated
                staging area with streaming size/quota enforcement, SHA-256
                auditing, magic-byte MIME verification, and optional fail-closed
                ICAP scanning over operator-configured profiles.
            </InfoBox>

            {#if (ft.allowedMimeTypes ?? []).length === 0}
                <InfoBox variant="warning">
                    <strong>Fail-closed:</strong> Allowed MIME types is empty,
                    so every upload and download will be rejected until at least
                    one explicit MIME type is added.
                </InfoBox>
            {/if}

            <div class="row">
                <div class="col-md-4">
                    <FormGroup floating label="Max file size (bytes)">
                        <input
                            class="form-control"
                            type="number"
                            min="1"
                            max="268435456"
                            step="1"
                            disabled={!$adminPermissions.targetsEdit}
                            value={ft.maxFileSizeBytes ?? 26214400}
                            onchange={e => {
                                const v = parseOptionalInt(
                                    e.currentTarget.value,
                                    1,
                                    268435456,
                                )
                                if (
                                    v !== undefined &&
                                    options.transferPolicy?.fileTransfer
                                ) {
                                    options.transferPolicy.fileTransfer.maxFileSizeBytes =
                                        v
                                }
                            }}
                        >
                        <small class="form-text text-muted">
                            Default 25 MiB (max 256 MiB).
                        </small>
                    </FormGroup>
                </div>
                <div class="col-md-4">
                    <FormGroup floating label="Max session total (bytes)">
                        <input
                            class="form-control"
                            type="number"
                            min="1"
                            max="1073741824"
                            step="1"
                            disabled={!$adminPermissions.targetsEdit}
                            value={ft.maxSessionTotalBytes ?? 104857600}
                            onchange={e => {
                                const v = parseOptionalInt(
                                    e.currentTarget.value,
                                    1,
                                    1073741824,
                                )
                                if (
                                    v !== undefined &&
                                    options.transferPolicy?.fileTransfer
                                ) {
                                    options.transferPolicy.fileTransfer.maxSessionTotalBytes =
                                        v
                                }
                            }}
                        >
                        <small class="form-text text-muted">
                            Default 100 MiB (max 1 GiB).
                        </small>
                    </FormGroup>
                </div>
                <div class="col-md-4">
                    <FormGroup floating label="Max files per session">
                        <input
                            class="form-control"
                            type="number"
                            min="1"
                            max="200"
                            step="1"
                            disabled={!$adminPermissions.targetsEdit}
                            value={ft.maxFilesPerSession ?? 20}
                            onchange={e => {
                                const v = parseOptionalInt(
                                    e.currentTarget.value,
                                    1,
                                    200,
                                )
                                if (
                                    v !== undefined &&
                                    options.transferPolicy?.fileTransfer
                                ) {
                                    options.transferPolicy.fileTransfer.maxFilesPerSession =
                                        v
                                }
                            }}
                        >
                        <small class="form-text text-muted">
                            Default 20 (max 200).
                        </small>
                    </FormGroup>
                </div>
            </div>

            <div class="mb-3">
                <label class="form-label" for="rbi-add-mime">
                    Allowed MIME types (no wildcards)
                </label>
                <div class="input-group mb-2">
                    <input
                        id="rbi-add-mime"
                        class="form-control font-monospace"
                        type="text"
                        placeholder="application/pdf"
                        disabled={!$adminPermissions.targetsEdit}
                        bind:value={newMimeType}
                        onkeydown={e => {
                            if (e.key === 'Enter') {
                                e.preventDefault()
                                addMimeType()
                            }
                        }}
                    >
                    <Button
                        type="button"
                        color="secondary"
                        outline
                        disabled={!$adminPermissions.targetsEdit}
                        onclick={() => addMimeType()}
                    >
                        <Fa icon={faPlus} fw />
                        Add
                    </Button>
                </div>
                <div class="d-flex flex-wrap gap-1 mb-2">
                    {#each COMMON_MIME_TYPES as preset (preset)}
                        {#if !(ft.allowedMimeTypes ?? []).includes(preset)}
                            <button
                                type="button"
                                class="btn btn-sm btn-outline-secondary font-monospace py-0 px-2"
                                disabled={!$adminPermissions.targetsEdit}
                                onclick={() => addMimeType(preset)}
                            >
                                + {preset}
                            </button>
                        {/if}
                    {/each}
                </div>
                {#if (ft.allowedMimeTypes ?? []).length > 0}
                    <div class="list-group list-group-flush">
                        {#each ft.allowedMimeTypes ?? [] as mime, i (mime)}
                            <div
                                class="list-group-item d-flex align-items-center justify-content-between py-1 px-0"
                            >
                                <code>{mime}</code>
                                <Button
                                    type="button"
                                    color="link"
                                    size="sm"
                                    class="text-danger p-0"
                                    disabled={!$adminPermissions.targetsEdit}
                                    aria-label={`Remove ${mime}`}
                                    onclick={() => removeMimeType(i)}
                                >
                                    <Fa icon={faTrash} fw />
                                </Button>
                            </div>
                        {/each}
                    </div>
                {/if}
            </div>

            <FormGroup floating label="ICAP scanner profile (optional)">
                <select
                    class="form-control"
                    disabled={!$adminPermissions.targetsEdit}
                    value={ft.icapProfile ?? ''}
                    onchange={e => {
                        if (options.transferPolicy?.fileTransfer) {
                            const val = e.currentTarget.value
                            options.transferPolicy.fileTransfer.icapProfile =
                                val || undefined
                        }
                    }}
                >
                    <option value="">None (no ICAP scan)</option>
                    {#each icapProfiles as profile (profile)}
                        <option value={profile}>{profile}</option>
                    {/each}
                    {#if ft.icapProfile &&
                        !icapProfiles.includes(ft.icapProfile)}
                        <option value={ft.icapProfile}>
                            {ft.icapProfile} (unconfigured — fail-closed)
                        </option>
                    {/if}
                </select>
                <small class="form-text text-muted">
                    Select a named profile defined in server config (<code
                        >rbi.icap_scanners</code
                    >). Arbitrary target URLs are disallowed to prevent SSRF.
                </small>
            </FormGroup>
        {/if}
    {/if}
</Section>

<Section title="Session limits" id="session-limits">
    <div class="row">
        <div class="col-md-6">
            <FormGroup floating label="Max duration (seconds)">
                <input
                    class="form-control"
                    type="number"
                    min="60"
                    step="1"
                    value={options.sessionLimits?.maxDurationSeconds ?? ''}
                    onchange={e => {
                        options.sessionLimits = {
                            ...options.sessionLimits,
                            maxDurationSeconds: parseOptionalInt(
                                e.currentTarget.value,
                                60,
                            ),
                        }
                    }}
                >
                <small class="form-text text-muted">
                    Minimum 60 seconds. Default: 3600 (1 hour).
                </small>
            </FormGroup>
        </div>

        <div class="col-md-6">
            <FormGroup floating label="Idle timeout (seconds)">
                <input
                    class="form-control"
                    type="number"
                    min="30"
                    step="1"
                    value={options.sessionLimits?.idleTimeoutSeconds ?? ''}
                    onchange={e => {
                        options.sessionLimits = {
                            ...options.sessionLimits,
                            idleTimeoutSeconds: parseOptionalInt(
                                e.currentTarget.value,
                                30,
                            ),
                        }
                    }}
                >
                <small class="form-text text-muted">
                    Minimum 30 seconds. Default: 900 (15 minutes).
                </small>
            </FormGroup>
        </div>
    </div>

    <div class="row">
        <div class="col-md-6">
            <FormGroup floating label="Max viewport width (px)">
                <input
                    class="form-control"
                    type="number"
                    min="320"
                    max="7680"
                    step="1"
                    value={options.sessionLimits?.viewportMax?.width ?? 1920}
                    onchange={e => updateViewportWidth(e.currentTarget.value)}
                >
            </FormGroup>
        </div>

        <div class="col-md-6">
            <FormGroup floating label="Max viewport height (px)">
                <input
                    class="form-control"
                    type="number"
                    min="240"
                    max="4320"
                    step="1"
                    value={options.sessionLimits?.viewportMax?.height ?? 1080}
                    onchange={e => updateViewportHeight(e.currentTarget.value)}
                >
            </FormGroup>
        </div>
    </div>
</Section>
