"""Sprint 3 demo: the whole real-time pipeline running in memory (no database).

Run from the project folder with:   python -m main.pipeline_demo
Change the three numbers below to try other loads.
"""
import time

from dao.analytics import get_incident_count_by_severity, get_most_affected_clients
from dao.in_memory_cybersentinel_service import InMemoryCyberSentinelService
from entity.client import Client
from entity.log_source import LogSource
from entity.sequence_rule import SequenceRule
from entity.threshold_rule import ThresholdRule
from util.event_pipeline import EventPipeline

SECONDS = 12                 # how long the demo runs
EVENTS_PER_SECOND = 1000     # total load across all sources
ATTACK_AT_SECOND = 4         # when to inject an attack into source 1

CLIENT_NAMES = ["Aurora Textiles", "BlueWave Logistics", "Cedar Health Labs", "Delta Foods",
                "Everest Finance", "Falcon Motors", "Greenfield Retail", "Horizon Telecom",
                "Indigo Pharma", "Jupiter Energy"]


def build_service():
    service = InMemoryCyberSentinelService()
    for name in CLIENT_NAMES:
        service.add_client(Client(0, name))
    for client in service.get_clients():
        for kind in ("Firewall", "Server", "Endpoint"):
            service.register_log_source(LogSource(0, client.client_id,
                                                  f"{client.company_name} - {kind}", kind))
    service.update_correlation_rule(ThresholdRule(
        1, "Brute Force Login", "THRESHOLD: 5 LOGIN_FAILED events", 60,
        event_type="LOGIN_FAILED", threshold=5))
    service.update_correlation_rule(SequenceRule(
        2, "Account Takeover", "SEQUENCE: failed login, success, privilege escalation", 300,
        steps=["LOGIN_FAILED", "LOGIN_SUCCESS", "PRIVILEGE_ESCALATION"]))
    return service


def main():
    service = build_service()
    source_ids = [s.source_id for s in service.get_sources()]
    service.add_incident_listener(lambda i: print(
        f"   >> INCIDENT {i.incident_id}: {i.severity}, rule {i.rule_id}, client {i.client_id}"))

    pipeline = EventPipeline(service, source_ids, events_per_second=EVENTS_PER_SECOND,
                             workers=4, seed=7)
    print(f"Starting: {len(source_ids)} sources, about {EVENTS_PER_SECOND} events per second\n")
    pipeline.start()
    try:
        last = 0
        for second in range(1, SECONDS + 1):
            time.sleep(1)
            if second == ATTACK_AT_SECOND:
                pipeline.inject_attack(source_ids[0])
                print("   (attack injected into source 1)")
            total = service.events_ingested
            print(f"t={second:>2}s | events/s={total - last:>5} | queue={pipeline.queue_depth:>4}"
                  f" | incidents={len(service.get_incidents())}")
            last = total
    finally:
        pipeline.stop()                      # always shut the threads down

    incidents = service.get_incidents()
    print(f"\nProduced {pipeline.produced} events, stored {service.events_ingested}.")
    print("Incidents by severity:", get_incident_count_by_severity(incidents))
    for row in get_most_affected_clients(service.get_clients(), incidents, 3):
        print("Most affected:", row.company_name, "-", row.open_incidents, "open")
    for source_id, final_time in pipeline.attacks:
        client_id = service.get_sources()[source_id - 1].client_id
        delays = [(i.raised_at - final_time).total_seconds() for i in incidents
                  if i.client_id == client_id and i.raised_at >= final_time]
        if delays:
            print(f"Attack on source {source_id}: first incident {min(delays):.2f} s after its last event")


if __name__ == "__main__":
    main()