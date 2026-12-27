<script lang="ts">
    import { AnalysisRowType, type AnalysisReport } from '$lib/analysis.svelte';
    let {
        report,
    }: {
        report: AnalysisReport;
    } = $props();

    const date_formatter = new Intl.DateTimeFormat(undefined, {
        timeStyle: 'long',
        dateStyle: 'short',
    });

    const analyzers = $derived(report.metadata.analyzers);
    const last_observations = $derived.by(() => {
        const last = new Map<number, Date>();
        for (const row of report.rows) {
            if (row.type === AnalysisRowType.Analysis) {
                row.events.forEach((event, idx) => { if (event) last.set(idx, row.packet_timestamp); });
                for (const extra of row.additional_events ?? []) last.set(extra.analyzer_index, row.packet_timestamp);
            }
        }
        return last;
    });

    const skipped_messages: Map<string, number> = $derived.by(() => {
        let map = new Map();
        for (const row of report.rows) {
            if (row.type === AnalysisRowType.Skipped) {
                let count = map.get(row.reason);
                if (count === undefined) {
                    count = 0;
                }
                map.set(row.reason, count + 1);
            }
        }
        return map;
    });
</script>

<div>
    <p class="text-lg underline">Signalling observations</p>
    <p>{report.statistics.logical_warning_incidents} warning incident(s); individual observations retained. These are heuristics, not proof of malicious tracking or a false base station.</p>
    {#if report.metadata.coverage.length}
        <details>
            <summary>Analyzer coverage at report start and last emitted observation</summary>
            <ul>
                {#each analyzers as analyzer, idx}
                    <li>{analyzer.name}: {last_observations.has(idx) ? date_formatter.format(last_observations.get(idx)) : 'No emitted observation; valid input not established'}</li>
                {/each}
            </ul>
            <ul>
                {#each report.metadata.coverage as item}
                    <li>{item.key}: {item.enabled ? item.coverage : 'disabled'} — {item.requirement}</li>
                {/each}
            </ul>
        </details>
    {/if}
    {#if report.statistics.num_warnings === 0 && report.statistics.num_informational_logs === 0}
        <p>Nothing to show!</p>
    {:else}
        <div class="overflow-x-auto">
            <table class="table-auto text-left">
                <thead class="p-2">
                    <tr class="bg-gray-300">
                        <th class="p-2">Timestamp</th>
                        <th class="p-2">Heuristic</th>
                        <th class="p-2">Observation</th>
                        <th class="p-2">Incident / evidence</th>
                        <th class="p-2">Severity</th>
                    </tr>
                </thead>
                <tbody>
                    {#each report.rows as row}
                        {#if row.type === AnalysisRowType.Analysis}
                            {@const parsed_date = new Date(row.packet_timestamp)}
                            {#each [...row.events.map((event, analyzer_index) => ({event, analyzer_index})), ...(row.additional_events ?? [])] as {event, analyzer_index: analyzerIndex}}
                                {#if event !== null}
                                    {@const analyzer = analyzers[analyzerIndex]}
                                    {@const event_type_class = {
                                        Informational: '',
                                        Low: 'bg-yellow-200',
                                        Medium: 'bg-orange-400',
                                        High: 'bg-red-600',
                                    }[event.event_type]}
                                    <tr class="even:bg-gray-200 odd:bg-white">
                                        <td class="p-2">{date_formatter.format(parsed_date)}</td>
                                        <td class="p-2">{analyzer.name} v{analyzer.version}</td>
                                        <td class="p-2">{event.message}</td>
                                        <td class="p-2">
                                            {#if row.incident}
                                                #{row.incident.incident_id}, packet {row.incident.packet_reference}
                                                <div>{row.incident.reason}</div>
                                                <div>Incident severity: {row.incident.severity}; new alert: {row.incident.alert_severity}</div>
                                                {#if row.incident.positioning}
                                                    {@const p = row.incident.positioning}
                                                    <div>{p.kind}; requests {p.requests_observed} (periodic {p.periodic_requests_observed}); response messages {p.response_messages_observed}; declines {p.declines_observed}</div>
                                                    <div>Estimate indications {p.estimate_indications_observed}; method indications {p.method_indications_observed}; successful fixes {p.successful_reports ?? 'unknown'}</div>
                                                    {#if p.repeated_sequence}<div>Repeated sequence/payload — not counted again</div>{/if}
                                                {/if}
                                            {/if}
                                        </td>
                                        <td class="p-2 {event_type_class} text-center"
                                            >{event.event_type}</td
                                        >
                                    </tr>
                                {/if}
                            {/each}
                        {/if}
                    {/each}
                </tbody>
            </table>
        </div>
    {/if}
</div>
{#if report.statistics.num_skipped_packets > 0}
    <div>
        <p class="text-lg underline">Unparsed Messages</p>
        <p>
            These are due to a limitation or bug in Rayhunter's parser, and aren't usually a
            problem. We'll not accept bug reports about them unless something else is going wrong
            (such as false-positives or definite false-negatives)
        </p>
        <div class="overflow-x-auto">
            <table class="table-auto text-left">
                <thead class="p-2">
                    <tr class="bg-gray-300">
                        <th scope="col" class="p-2">Total Msgs Affected</th>
                        <th scope="col">Reason/Error</th>
                    </tr>
                </thead>
                <tbody>
                    {#each skipped_messages.entries() as [message, count]}
                        <tr class="even:bg-gray-200 odd:bg-white">
                            <td class="text-center">{count}</td>
                            <td>{message}</td>
                        </tr>
                    {/each}
                </tbody>
            </table>
        </div>
    </div>
{/if}
