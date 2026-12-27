import { describe, expect, it } from 'vitest';
import { cell_status, signal, type CellInfo } from './cellInfo';

describe('live cell display', () => {
    const empty = {serving: null, neighbors: [], history: [], neighbor_reports_observed: false};
    it('does not present stale or unavailable measurements as live', () => {
        expect(cell_status(null)).toContain('unavailable');
        expect(cell_status({...empty, status:'stale'} as CellInfo)).toContain('No fresh');
        expect(cell_status({...empty, status:'profile_disabled'} as CellInfo)).toContain('signalling-only');
        expect(cell_status({...empty, status:'paused'} as CellInfo)).toContain('paused');
    });
    it('keeps absent and invalid signal values distinct from zero', () => {
        expect(signal(null,'dBm')).toBe('—');
        expect(signal(NaN,'dBm')).toBe('—');
        expect(signal(-95.5,'dBm')).toBe('-95.5 dBm');
    });
});
