<script lang="ts">
    import { faPlus, faTrash } from '@fortawesome/free-solid-svg-icons'
    import { Button, FormGroup, Input } from '@sveltestrap/sveltestrap'
    import {
        PostQuantumTargetProtocol,
        RemoteBrowserClipboardMode,
        type TargetOptionsTargetRemoteBrowserOptions,
        TlsMode,
    } from 'admin/lib/api'
    import Section from 'admin/lib/Section.svelte'
    import InfoBox from 'common/InfoBox.svelte'
    import Fa from 'svelte-fa'
    import TlsConfiguration from '../../../TlsConfiguration.svelte'

    interface Props {
        id: string
        name: string
        options: TargetOptionsTargetRemoteBrowserOptions
    }

    let { options = $bindable() }: Props = $props()

    let newOrigin = $state('')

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
            }
        }
    })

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
        <TlsConfiguration
            bind:value={options.tls}
            protocol={PostQuantumTargetProtocol.RemoteBrowser}
        />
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
            <Button
                type="button"
                color="secondary"
                outline
                onclick={addOrigin}
            >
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

    <label
        for="allowPrivateEgress"
        class="d-flex align-items-center mb-2"
    >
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
