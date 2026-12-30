"""Sprint 3 demo, part 2: the silent-source sweep, the live per-client summary and
on-call paging, all running on top of the pipeline.

Run from the project folder with:   python -m main.monitoring_demo
The timers are short on purpose so you can see everything within about 15 seconds.
"""
import time
from datetime import timedelta

from entity.analyst import Analyst
from entity.silent_source_rule import SilentSourceRule
from main.pipeline_demo import build_service
from util.client_summary import ClientSummaryAggregator
from util.event_pipeline import EventPipeline
from util.on_call_pager import OnCallPager
from util.silent_source_sweep import SilentSourceSweep

SECONDS = 15
SWEEP_EVERY = 2                          # seconds (the real system uses 30)
SILENT_AFTER = timedelta(seconds=5)      # the real system uses 5 minutes
ATTACK_AT_SECOND = 3


def main():
    service = build_service()
    service.update_correlation_rule(SilentSourceRule(
        3, "Source Went Silent", "SYSTEM: no events from a source for a while", 300))
    first = service.add_analyst(Analyst(0, "Asha", "Kumar", "asha.kumar@aegis.example"))
    second = service.add_analyst(Analyst(0, "Bala", "Raman", "bala.raman@aegis.example"))

    # the first analyst never answers, so we can watch the page escalate
    pager = OnCallPager(first, second, ack_timeout=2.0,
                        ack_plan={first.analyst_id: None, second.analyst_id: 0.5},
                        say=print, seed=3)
    service.add_incident_listener(pager.handle_incident)
    service.add_incident_listener(lambda i: print(
        f"   >> INCIDENT {i.incident_id}: {i.severity}, rule {i.rule_id}, client {i.client_id}"))

    all_sources = [s.source_id for s in service.get_sources()]
    silent_source = all_sources[-1]                 # this one never gets any events
    pipeline = EventPipeline(service, all_sources[:-1], events_per_second=800, workers=4, seed=7)
    sweep = SilentSourceSweep(service, silent_rule_id=3, interval_seconds=SWEEP_EVERY,
                              stale_after=SILENT_AFTER,
                              on_silent=lambda s: print(f"   (sweep) source {s.source_id} "
                                                        f"'{s.source_name}' went silent -> Offline"))
    summaries = ClientSummaryAggregator(service)

    print(f"Source {silent_source} will send nothing. Attack in source 1 at t={ATTACK_AT_SECOND}s.\n")
    pipeline.start()
    sweep.start()
    try:
        for second_number in range(1, SECONDS + 1):
            time.sleep(1)
            if second_number == ATTACK_AT_SECOND:
                pipeline.inject_attack(all_sources[0])
                print("   (attack injected into source 1)")
            if second_number % 5 == 0:
                print(f"\n--- live summary at t={second_number}s (all clients worked out at once) ---")
                for row in sorted(summaries.compute(), key=lambda r: -r.open_incidents)[:4]:
                    print(f"   {row.company_name:<20} open={row.open_incidents}  "
                          f"events={row.events_total:>5}  rate={row.events_per_second:>6}/s")
                print()
    finally:
        sweep.stop()
        pipeline.stop()
        pager.shutdown()

    print("\nSources not Active:", {s.source_id: s.status for s in service.get_sources()
                                    if s.status != "Active"})
    print("Pages sent:", len(pager.attempts), "| delivered:", sum(a.delivered for a in pager.attempts))


if __name__ == "__main__":
    main()