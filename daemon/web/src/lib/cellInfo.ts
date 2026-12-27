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
export type SecurityStatus = 'observed' | 'unknown' | 'stale' | 'unmatched' | 'paused';
export interface SecuritySelection {
    ciphering: number | null;
    integrity: number | null;
    observed_at: string;
    response: 'not_observed' | 'completion_observed' | 'failure_observed';
}
export interface CellSecurity {
    rrc: { selection: SecuritySelection; earfcn: number; pci: number; matches_serving: boolean } | null;
    nas: SecuritySelection | null;
    rrc_status: SecurityStatus;
    nas_status: SecurityStatus;
}
export interface CellInfo {
    status: 'observed' | 'waiting' | 'paused' | 'profile_disabled' | 'stale';
    serving: ServingCell | null;
    neighbors: CellMeasurement[];
    history: ServingCell[];
    neighbor_reports_observed: boolean;
    connected_report?: boolean;
    unmapped_neighbors?: boolean;
    security?: CellSecurity;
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

export function security_algorithm(kind: 'ciphering' | 'integrity', code: number | null): string {
    if (code === null || !Number.isInteger(code) || code < 0 || code > 7) return 'Unknown';
    const name = kind === 'ciphering' ? 'EEA' : 'EIA';
    if (code === 0) return name + '0 / NULL';
    if (code <= 3) return '128-' + name + code + ' / ' + ['SNOW 3G', 'AES', 'ZUC'][code - 1];
    return name + code + ' / reserved or unsupported';
}

export function security_status(status: SecurityStatus | undefined): string {
    switch (status) {
        case 'paused': return 'Recording paused';
        case 'stale': return 'Observation expired';
        case 'unmatched': return 'No matching serving-cell observation';
        case 'observed': return 'Security Mode Command observed';
        default: return 'Not observed / unknown';
    }
}

export function security_response(selection: SecuritySelection, layer: 'rrc' | 'nas'): string {
    switch (selection.response) {
        case 'completion_observed': return 'Completion message observed after request';
        case 'failure_observed': return layer === 'rrc' ? 'Failure message observed after request' : 'Reject message observed after request';
        default: return 'No matching response observed';
    }
}
