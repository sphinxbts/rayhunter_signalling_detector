<script lang="ts">
    import { security_algorithm, security_response, security_status, type CellSecurity } from '$lib/cellInfo';
    let { security }: { security: CellSecurity | undefined } = $props();
    let layers = $derived([
        { key: 'rrc' as const, label: 'Access stratum (RRC)', status: security?.rrc_status, selection: security?.rrc?.selection },
        { key: 'nas' as const, label: 'Core network (NAS)', status: security?.nas_status, selection: security?.nas },
    ]);
</script>

<section class="mt-4 border-t border-gray-200 pt-3" aria-label="LTE security observations">
    <h3 class="font-medium mb-2">LTE security</h3>
    <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
        {#each layers as layer (layer.key)}
            <div class="rounded-md border border-gray-200 p-3">
                <h4 class="text-sm font-semibold">{layer.label}</h4>
                {#if layer.selection}
                    <div class="grid grid-cols-2 gap-2 mt-2">
                        {#each [{ label: 'Requested ciphering', kind: 'ciphering' as const, code: layer.selection.ciphering }, { label: 'Requested integrity', kind: 'integrity' as const, code: layer.selection.integrity }] as algorithm (algorithm.kind)}
                            <div class={algorithm.code === 0 ? 'rounded-md p-2 border border-red-300 bg-red-50 text-red-800' : 'rounded-md p-2 border border-gray-200 bg-gray-50'}>
                                <div class="text-xs">{algorithm.label}</div>
                                <div class="font-semibold text-sm">{security_algorithm(algorithm.kind, algorithm.code)}</div>
                            </div>
                        {/each}
                    </div>
                    <p class="mt-2 text-sm {layer.selection.response === 'failure_observed' ? 'text-red-700' : 'text-gray-700'}">{security_response(layer.selection, layer.key)}</p>
                    <p class="mt-1 text-xs text-gray-600">Request seen: {new Date(layer.selection.observed_at).toLocaleTimeString()}</p>
                    {#if layer.key === 'rrc' && security?.rrc}
                        <p class="mt-1 text-xs text-gray-600">PCI {security.rrc.pci} · EARFCN {security.rrc.earfcn} — {security.rrc.matches_serving ? 'matches recent serving-cell radio reference' : 'serving-cell match unavailable'}</p>
                    {:else if layer.key === 'nas'}
                        <p class="mt-1 text-xs text-gray-600">Modem NAS context; not attributable to a particular cell.</p>
                    {/if}
                {:else}
                    <p class="mt-2 text-sm text-gray-600">{security_status(layer.status)}</p>
                    <div class="grid grid-cols-2 gap-2 mt-2 text-sm text-gray-600">
                        <span>Ciphering: Unknown</span><span>Integrity: Unknown</span>
                    </div>
                {/if}
            </div>
        {/each}
    </div>
    <p class="mt-2 text-xs text-gray-500">Last observed requests, not proof of active link protection or encrypted user traffic. EEA0/EIA0 requests select null protection; a null request alone does not establish an attack. Unknown does not mean unencrypted.</p>
</section>
