<script lang="ts">
    import { cell_status, signal, type CellInfo } from '$lib/cellInfo';
    import CellSecurityView from './CellSecurityView.svelte';
    let { info }: { info: CellInfo | null } = $props();
    const clock = (value: string) => new Date(value).toLocaleTimeString();
</script>

<section class="rounded-lg border border-gray-300 bg-white p-4 shadow-sm">
    <div class="flex flex-wrap items-center justify-between gap-2 mb-3">
        <h2 class="text-lg font-semibold">Live LTE cells</h2>
        <span class="text-sm text-gray-600">{cell_status(info)}</span>
    </div>
    {#if info?.serving}
        {@const serving = info.serving}
        <h3 class="font-medium mb-2">Serving cell {serving.source === 'rrc_connected_report' ? '(connected-mode RRC report)' : '(idle ML1)'}</h3>
        <div class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
            {#each [['RSRP', signal(serving.rsrp_dbm, 'dBm')], ['RSRQ', signal(serving.rsrq_db, 'dB')], ['RSSI', signal(serving.rssi_dbm, 'dBm')], ['PCI', String(serving.pci)], ['EARFCN', String(serving.earfcn)], ['LTE band', serving.band === null ? '—' : String(serving.band)]] as field (field[0])}
                <div class="rounded-md bg-gray-50 border border-gray-200 p-2">
                    <div class="text-xs text-gray-600">{field[0]}</div>
                    <div class="font-semibold font-mono">{field[1]}</div>
                </div>
            {/each}
        </div>
        <div class="mt-2 flex flex-wrap gap-x-5 gap-y-1 text-sm text-gray-700">
            <span>PLMN: {serving.identity?.mcc ?? '—'} / {serving.identity?.mnc ?? '—'}</span>
            <span>Cell ID: {serving.identity?.cell_id ?? '—'}</span>
            <span>TAC: {serving.identity?.tac ?? '—'}</span>
            <span>Last seen: {clock(serving.last_seen)}</span>
        </div>
        {#if !serving.identity}<p class="mt-1 text-xs text-gray-500">No matching SIB1 identity observed.</p>{/if}
    {:else if info?.status === 'observed'}
        <p class="text-sm text-gray-600">No fresh serving-cell measurement.</p>
    {/if}
    <CellSecurityView security={info?.security} />
    {#if info?.status === 'observed'}
        <h3 class="font-medium mt-4 mb-2">Neighbouring cells ({info.neighbors.length})</h3>
        {#if info.neighbors.length}
            <div class="overflow-x-auto">
                <table class="w-full text-sm text-left">
                    <thead class="text-xs text-gray-600 border-b"><tr><th>PCI</th><th>EARFCN</th><th>Band</th><th>RSRP</th><th>RSRQ</th><th>RSSI</th><th>Last seen</th></tr></thead>
                    <tbody>{#each info.neighbors as n (`${n.earfcn}-${n.pci}`)}
                        <tr class="border-b border-gray-100"><td class="py-2 font-mono">{n.pci}</td><td>{n.earfcn}</td><td>{n.band ?? '—'}</td><td>{signal(n.rsrp_dbm, 'dBm')}</td><td>{signal(n.rsrq_db, 'dB')}</td><td>{signal(n.rssi_dbm, 'dBm')}</td><td>{clock(n.last_seen)}</td></tr>
                    {/each}</tbody>
                </table>
            </div>
        {:else}
            <p class="text-sm text-gray-600">{info.neighbor_reports_observed ? 'No neighbouring cells in the latest reports.' : 'No fresh neighbour reports. This does not establish that no neighbours exist.'}</p>
        {/if}
        {#if info.unmapped_neighbors}<p class="mt-2 text-sm text-gray-600">Connected-mode neighbour report observed, but its measurement ID could not be mapped to an LTE carrier.</p>{/if}
        <p class="mt-2 text-xs text-gray-500">PCI and EARFCN describe local radio signals, not unique tower identities. Connected-mode RRC values are quantized estimates and RSSI is unavailable. Reports arrive only when configured by the network.</p>
    {/if}
    {#if info?.history.length}
        <details class="mt-3 border-t border-gray-200 pt-3">
            <summary class="cursor-pointer text-sm font-medium">Serving-cell observations this recording ({info.history.length})</summary>
            <div class="overflow-x-auto">
                <table class="w-full text-sm text-left"><thead><tr><th>PCI</th><th>EARFCN</th><th>Cell ID</th><th>TAC</th><th>RSRP</th><th>Last seen</th></tr></thead><tbody>
                    {#each info.history as h, i (`${i}-${h.earfcn}-${h.pci}`)}
                        <tr class="border-t border-gray-100"><td class="py-1">{h.pci}</td><td>{h.earfcn}</td><td>{h.identity?.cell_id ?? '—'}</td><td>{h.identity?.tac ?? '—'}</td><td>{signal(h.rsrp_dbm, 'dBm')}</td><td>{clock(h.last_seen)}</td></tr>
                    {/each}
                </tbody></table>
            </div>
        </details>
    {/if}
</section>
