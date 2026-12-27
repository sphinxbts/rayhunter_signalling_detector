// Adapted from sphinxbts/rayhunter_LPP (GPL-3.0). Radio references, not subscriber identities.
export interface CellIdentity {
    mcc: string | null;
    mnc: string | null;
    cell_id: number | null;
    tac: number | null;
}
export interface CellMeasurement {
    pci: number;
    earfcn: number;
    band: number | null;
    rsrp_dbm: number | null;
    rsrq_db: number | null;
    rssi_dbm: number | null;
    last_seen: string;
    source?: 'idle_ml1' | 'rrc_connected_report';
}
export interface ServingCell extends CellMeasurement { identity: CellIdentity | null; }
export interface CellInfo {
    status: 'observed' | 'waiting' | 'paused' | 'profile_disabled' | 'stale';
    serving: ServingCell | null;
    neighbors: CellMeasurement[];
    history: ServingCell[];
    neighbor_reports_observed: boolean;
    connected_report?: boolean;
    unmapped_neighbors?: boolean;
}

export async function get_cell_info(): Promise<CellInfo> {
    const response = await fetch('/api/cell-info', { cache: 'no-store' });
    if (!response.ok) throw new Error('Cell measurements unavailable');
    return response.json();
}
export function signal(value: number | null, unit: string): string {
    return value === null || !Number.isFinite(value) ? '—' : value.toFixed(1) + ' ' + unit;
}
export function cell_status(info: CellInfo | null): string {
    if (!info) return 'Cell measurement API unavailable';
    switch (info.status) {
        case 'paused': return 'Recording paused — measurements unavailable';
        case 'profile_disabled': return 'signalling-only profile: waiting for connected-mode RRC reports; idle ML1 disabled';
        case 'stale': return 'No fresh measurements in the last 30 seconds';
        case 'waiting': return 'Waiting for supported LTE measurement logs';
        case 'observed': return 'Recent LTE measurements';
    }
}
