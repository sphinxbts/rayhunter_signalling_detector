import { describe, expect, it } from 'vitest';
import { cell_status, signal, security_algorithm, security_status, security_response, type CellInfo } from './cellInfo';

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

describe('live security display', () => {
    it('distinguishes null, known, reserved and unknown algorithms', () => {
        expect(security_algorithm('ciphering', 0)).toBe('EEA0 / NULL');
        expect(security_algorithm('integrity', 0)).toBe('EIA0 / NULL');
        expect(security_algorithm('ciphering', 1)).toBe('128-EEA1 / SNOW 3G');
        expect(security_algorithm('integrity', 2)).toBe('128-EIA2 / AES');
        expect(security_algorithm('ciphering', 3)).toBe('128-EEA3 / ZUC');
        expect(security_algorithm('integrity', 7)).toContain('reserved');
        expect(security_algorithm('ciphering', null)).toBe('Unknown');
        expect(security_algorithm('integrity', 8)).toBe('Unknown');
    });
    it('labels expired and unobserved values without claiming encryption', () => {
        expect(security_status('stale')).toBe('Observation expired');
        expect(security_status(undefined)).toContain('unknown');
        expect(security_status('paused')).toContain('paused');
        const selection = { ciphering: 2, integrity: 2, observed_at: '', response: 'completion_observed' as const };
        expect(security_response(selection, 'rrc')).toBe('Completion message observed after request');
        expect(security_response({...selection, response: 'failure_observed'}, 'nas')).toContain('Reject');
    });
});
