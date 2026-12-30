"""The conveyor belt: producers -> bounded queue -> worker pool -> service,
plus an evaluator that checks the busy sources against the rules."""
import asyncio
import logging
import queue
import random
import threading
from concurrent.futures import ThreadPoolExecutor

from exception.log_source_not_found_error import LogSourceNotFoundError
from exception.log_source_offline_error import LogSourceOfflineError
from util.security_event_producer import SecurityEventProducer

log = logging.getLogger(__name__)


class EventPipeline:

    def __init__(self, service, source_ids, events_per_second=1000, queue_size=5000,
                 workers=4, evaluate_every=0.5, attack_probability=0.0, seed=None):
        rng = random.Random(seed)
        per_source = events_per_second / max(1, len(source_ids))
        self._service = service
        self._producers = {}
        for sid in source_ids:
            rate = per_source * rng.uniform(0.5, 1.5)        # a random rate for each source
            self._producers[sid] = SecurityEventProducer(
                sid, rate, attack_probability, random.Random(rng.random()))
        self._queue = queue.Queue(maxsize=queue_size)          # the bounded belt
        self._workers = workers
        self._evaluate_every = evaluate_every
        self._stop = threading.Event()
        self._dirty = set()                                    # sources with new events
        self._dirty_lock = threading.Lock()
        self._threads = []
        self._pool = None
        self.attacks = []          # (source_id, time of the final attack event)
        self.produced = 0
        self.backpressure_waits = 0

    # ---- numbers for the dashboard ----
    @property
    def queue_depth(self):
        return self._queue.qsize()

    # ---- control ----
    def start(self):
        self._pool = ThreadPoolExecutor(max_workers=self._workers, thread_name_prefix="worker")
        for _ in range(self._workers):
            self._pool.submit(self._worker)
        for target, name in ((self._run_producers, "producers"), (self._evaluate_loop, "evaluator")):
            thread = threading.Thread(target=target, name=name, daemon=True)
            thread.start()
            self._threads.append(thread)

    def stop(self):
        self._stop.set()
        self._threads[0].join()                  # producers stop first
        for _ in range(self._workers):
            self._queue.put(None)                # one "go home" note for each worker
        self._pool.shutdown(wait=True)           # workers finish what is on the belt
        self._threads[1].join()
        self._evaluate_dirty()                   # one last check

    def inject_attack(self, source_id):
        self._producers[source_id].request_attack()

    # ---- producers (many lightweight asyncio tasks in one thread) ----
    def _run_producers(self):
        asyncio.run(self._producers_main())

    async def _producers_main(self):
        tasks = [asyncio.create_task(p.run(self._emit, self._stop.is_set))
                 for p in self._producers.values()]
        await asyncio.gather(*tasks)

    async def _emit(self, event):
        while True:
            try:
                self._queue.put_nowait(event)
                break
            except queue.Full:                   # belt is full: wait, never drop
                self.backpressure_waits += 1
                await asyncio.sleep(0.002)
        self.produced += 1
        if event.attack_final:
            self.attacks.append((event.source_id, event.occurred_at))

    # ---- workers (a pool of threads taking events off the belt) ----
    def _worker(self):
        while True:
            event = self._queue.get()
            if event is None:
                return
            try:
                self._service.ingest_event(event.source_id, event.event_type, event.severity,
                                           event.raw_message, event.occurred_at)
            except LogSourceNotFoundError:
                log.warning("Event for unknown source %s ignored", event.source_id)
                continue
            except Exception:
                log.exception("Could not ingest an event")
                continue
            with self._dirty_lock:
                self._dirty.add(event.source_id)

    # ---- evaluator: checks sources that received events since the last round ----
    def _evaluate_loop(self):
        while not self._stop.wait(self._evaluate_every):
            self._evaluate_dirty()

    def _evaluate_dirty(self):
        with self._dirty_lock:
            batch, self._dirty = self._dirty, set()
        for source_id in batch:
            try:
                self._service.evaluate_correlation(source_id)
            except (LogSourceOfflineError, LogSourceNotFoundError):
                pass                             # nothing to do for these
            except Exception:
                log.exception("Evaluation failed for source %s", source_id)