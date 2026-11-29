"""Minimum spacing between requests to the same address, and a cap on simultaneous connections per network.

``IpPacer`` spaces individual requests (HTTP fetches). ``Gap`` and ``split_rounds`` space whole tool batches:
a batch never holds two targets with the same address, and the next batch starts only after the minimum
interval has passed since the previous one ended, so every address sees at least that long a pause.

``SubnetLimiter`` bounds how many connections are open at once to one /24 (IPv4) or /48 (IPv6). It is shared by
every stage and thread of a process. ``BackoffState`` lowers that bound for a network that times out repeatedly
or answers 429/503 and lets it recover after a quiet period.

Lock order: a ``ContactLedger`` or ``IpPacer`` lock may be held while taking the limiter lock, never the other
way round. The limiter lock is a leaf: nothing is called while it is held, and a waiter never sleeps holding a
lock. The limiter is only ever asked without blocking (``try_acquire``) from inside the ledger or pacer lock,
so a caller that waits for a slot holds no address and no slot while it waits.

When the stages run as several processes, ``limiter_for`` can return a ``LimiterClient`` instead (see
``limiterd.py``): the same interface, with the counts, the tickets and the pause between two contacts of an address
held machine-wide by a daemon. The callers then pass the addresses along (``ips=``) and the client talks to the
daemon; the ledger and the pacer ask it outside their own locks (marking the addresses as being claimed first), and
the daemon never calls back, so the lock order is unchanged.
"""
from __future__ import annotations

import ipaddress
import logging
import math
import os
import random
import threading
import time
from collections import deque
from typing import Any, Callable, Iterable, Mapping, TypeVar

T = TypeVar("T")
_SLICE = 0.5
_CHECK = 1.0               # longest sleep of a pacer waiter between looks at the kill switch
_LIMIT_POLL = 0.25          # how often a caller blocked only by the network cap looks again (the floor)
_LIMIT_POLL_CAP = 1.0       # a repeatedly refused caller backs off to this, unless the limiter asks for longer
_LIMIT_HINT_MAX = 10.0      # longest wait hint of the limiter that is honoured in one go
_LIMIT_GROWTH = 1.5
_LIMIT_JITTER = 0.1         # extra, never less: waits only get longer by up to this fraction


def refusal_delay(hint: float | None, refusals: int, rand: Callable[[], float] = random.random) -> float:
    """How long a caller refused ``refusals`` times in a row waits before it asks again.

    Never shorter than the limiter's hint nor than ``_LIMIT_POLL``; it grows with repeated refusals up to
    ``_LIMIT_POLL_CAP`` (a longer hint is honoured as given, up to ``_LIMIT_HINT_MAX``) and carries a little jitter.
    """
    hint = 0.0 if hint is None or hint != hint else min(max(float(hint), 0.0), _LIMIT_HINT_MAX)
    base = max(hint, _LIMIT_POLL)
    grown = min(_LIMIT_POLL * _LIMIT_GROWTH ** max(refusals - 1, 0), _LIMIT_POLL_CAP)
    return max(base, grown) * (1.0 + _LIMIT_JITTER * rand())
DEFAULT_RETRY_AFTER_MAX_HOLD = 30.0     # longest a network is left alone after one Retry-After
DEFAULT_SUBNET_WAIT_MAX = 120.0         # longest a request waits for a network slot before it is skipped
WAIT_OK, WAIT_STOPPED, WAIT_BUSY = "ok", "stopped", "network_busy"
_HINT_CAP = 1.0             # longest delay between two looks of a caller held by a full network
_HINT_GROWTH = 1.5
_PRUNE_EVERY = 4096        # releases between sweeps for idle back-off records
log = logging.getLogger(__name__)


class PacingViolation(AssertionError):
    """A spacing or in-flight invariant did not hold (raised only in strict mode)."""


_strict = os.environ.get("SCANNER_PACING_STRICT", "") not in ("", "0")
_violations: list[str] = []
_violation_count = 0
_violation_lock = threading.Lock()


def set_strict(flag: bool) -> bool:
    """Make an invariant violation raise ``PacingViolation``; returns the previous setting (for tests)."""
    global _strict
    previous, _strict = _strict, bool(flag)
    return previous


def violations() -> tuple[int, list[str]]:
    """(total count, the first messages) of the violations seen so far."""
    with _violation_lock:
        return _violation_count, list(_violations)


def reset_violations() -> None:
    global _violation_count
    with _violation_lock:
        _violation_count = 0
        _violations.clear()


def _violation(message: str) -> None:
    global _violation_count
    with _violation_lock:
        _violation_count += 1
        if len(_violations) < 100:
            _violations.append(message)
            log.warning("pacing invariant violated: %s", message)
    if _strict:
        raise PacingViolation(message)


def _nap(seconds: float, sleep: Callable[[float], None], stop_event: Any) -> None:
    """Sleep, but wake at once if ``stop_event`` is set."""
    if stop_event is None:
        sleep(seconds)
    else:
        stop_event.wait(seconds)


def _sleep_until(deadline: float, killed: Callable[[], bool], now: Callable[[], float], sleep: Callable[[float], None],
                 stop_event: Any = None, slice_seconds: float = _SLICE) -> bool:
    """Sleep until ``deadline``; returns False if a stop condition fired first (checked every ``slice_seconds``)."""
    while True:
        if killed() or (stop_event is not None and stop_event.is_set()):
            return False
        remaining = deadline - now()
        if remaining <= 0:
            return True
        _nap(min(slice_seconds, remaining), sleep, stop_event)


def _unreachable(limiter: Any) -> bool:
    """True if ``limiter`` is a daemon client that cannot reach its daemon now (an in-process limiter never is)."""
    check = getattr(limiter, "unreachable", None)
    return callable(check) and check() is True


def _retry_in(limiter: Any) -> float:
    """Seconds until a daemon client tries to reach its daemon again, at least a short beat."""
    try:
        return max(float(limiter.retry_in()), 0.05)
    except (AttributeError, TypeError, ValueError):
        return 0.05


def hint_delay(reason: str | None, wait: float, refusals: int = 0, default: float = _LIMIT_POLL,
               rng: Callable[[], float] = random.random) -> float:
    """When to ask the limiter again after a refusal, from the reason and wait it gave (``refusals``: how many
    refusals came before this one in a row). A pause that is not over is asked about when it ends; a full network
    starts at the hint, grows by half each time up to a second, and is spread so waiting threads do not ask in step.
    Only the time of the next question is chosen here: a grant is the limiter's alone."""
    try:
        wait = float(wait)
    except (TypeError, ValueError):
        return default
    if reason == "gap" and wait > 0:
        return max(wait, 0.01)
    if reason == "startup" and wait > 0:
        return min(max(wait, 0.05), _HINT_CAP)
    if reason == "full" and wait > 0:
        return min(wait * _HINT_GROWTH ** min(refusals, 16), max(_HINT_CAP, wait)) * (0.8 + 0.4 * rng())
    return default


class IpPacer:
    """Thread-safe: a request to an address is released at least ``min_interval`` after the previous release.

    A caller reserves its place in the address's queue when it arrives (slot = the later of now and the previous
    reservation, which then moves ``min_interval`` on) and sleeps until that deadline in one wait, so thousands of
    waiting threads do not wake in turn to look again. Wake-ups happen at the deadline, at a stop, and every
    ``poll`` seconds to look at ``killed``.

    The gap itself is measured from the actual previous release, which is checked again when the caller wakes. A
    waiter that wakes late (a busy CPU) therefore pushes the next release back instead of shortening the gap
    after it. A reservation that is never used because of a stop is simply skipped.

    With a ``limiter`` a release also needs a free connection slot for the address's network. The slot is held
    until ``done`` is called, which also reports how the request went so the limiter can back off. A caller held
    only by a full network looks again every ``_LIMIT_POLL`` seconds, keeping its place in the queue. Once its own
    pause is over and the network has still not had room for ``max_wait`` seconds, ``admit`` gives up with
    ``WAIT_BUSY``: nothing is sent and the pause clock of the address is not started.
    """

    def __init__(self, min_interval: float, killed: Callable[[], bool] = lambda: False,
                 now: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                 stop_event: Any = None, poll: float = _CHECK, limiter: "SubnetLimiter | None" = None,
                 max_wait: float | None = DEFAULT_SUBNET_WAIT_MAX) -> None:
        self.min_interval = float(min_interval)
        self.max_wait = None if max_wait is None else float(max_wait)
        self._killed, self._now, self._sleep, self._stop = killed, now, sleep, stop_event
        self._poll = min(max(float(poll), 0.01), _CHECK)    # longest sleep between looks at the kill switch
        self._next: dict[str, float] = {}       # first unreserved slot per address
        self._last: dict[str, float] = {}       # when each address was actually released last
        self._claiming: set[str] = set()        # addresses whose slot is being asked for outside the lock
        self._lock = threading.Lock()
        self.limiter = limiter
        self._grants = 0

    def _prune(self, now: float) -> None:
        """Forget addresses whose pause has passed: an absent address is due at once."""
        self._next = {ip: due for ip, due in self._next.items() if due > now}
        self._last = {ip: at for ip, at in self._last.items() if at + self.min_interval > now}

    def _grant_locked(self, ip: str, now: float) -> None:
        last = self._last.get(ip, float("-inf"))
        if last != float("-inf") and now - last < self.min_interval - 1e-6:
            _violation(f"{ip} contacted again {now - last:.3f} s after its last contact")
        if self.min_interval > 0:
            self._last[ip] = now
            self._next[ip] = max(self._next.get(ip, now), now + self.min_interval)
            self._grants += 1
            if self._grants % (1 << 16) == 0:
                self._prune(now)

    def wait(self, ip: str) -> bool:
        """Block until a request to ``ip`` may start. False means do not send (a stop, or a network kept busy too long)."""
        return self.admit(ip) == WAIT_OK

    def admit(self, ip: str) -> str:
        """Like ``wait`` but says why a request may not start: ``WAIT_OK``, ``WAIT_STOPPED`` or ``WAIT_BUSY``."""
        if self.min_interval <= 0 and self.limiter is None:
            return WAIT_STOPPED if (self._killed() or (self._stop is not None and self._stop.is_set())) else WAIT_OK
        counts = {self.limiter.key_of(ip): 1} if self.limiter is not None else None
        slot: float | None = None
        blocked_since: float | None = None      # when the network first refused this caller with its own pause over
        retry_at = float("-inf")                # the limiter is not asked again before this
        refusals = 0
        while True:
            if self._killed() or (self._stop is not None and self._stop.is_set()):
                return WAIT_STOPPED
            claiming = False
            with self._lock:
                now = self._now()
                if slot is None:
                    slot = max(now, self._next.get(ip, float("-inf")))
                    if self.min_interval > 0:
                        self._next[ip] = slot + self.min_interval
                last = self._last.get(ip, float("-inf"))
                earliest = max(slot, last + self.min_interval) if self.min_interval > 0 else slot
                if now < earliest - 1e-9:
                    delay = earliest - now
                elif now < retry_at:
                    delay = retry_at - now
                elif ip in self._claiming:
                    delay = 0.01            # another thread is asking the limiter for this address
                elif counts is None:
                    self._grant_locked(ip, now)
                    return WAIT_OK
                else:
                    self._claiming.add(ip)
                    claiming = True
            if claiming:
                # The limiter may be a daemon behind a socket: ask without holding the pacer lock.
                reason, hint = None, 0.0
                ask = None
                try:
                    ask = getattr(self.limiter, "try_acquire_hint", None)
                    if ask is not None:
                        got, reason, hint = ask(counts, ips=[ip])
                    else:
                        got = self.limiter.try_acquire(counts, ips=[ip])
                finally:
                    with self._lock:
                        self._claiming.discard(ip)
                if got:
                    with self._lock:
                        self._grant_locked(ip, self._now())
                    return WAIT_OK
                now = self._now()
                refusals += 1
                if _unreachable(self.limiter):
                    # An absent daemon is not a busy network: it does not count against max_wait.
                    blocked_since = None
                    delay = _retry_in(self.limiter)
                else:
                    if blocked_since is None:
                        blocked_since = now
                    if self.max_wait is not None and now - blocked_since >= self.max_wait:
                        return WAIT_BUSY
                    if ask is not None:
                        delay = hint_delay(reason, hint, refusals - 1, _LIMIT_POLL)
                    else:
                        delay = refusal_delay(getattr(self.limiter, "wait_hint", lambda: None)(), refusals)
                    if self.max_wait is not None:
                        delay = min(delay, max(blocked_since + self.max_wait - now, 0.01))
                    if ask is None:
                        retry_at = now + delay
            _nap(min(self._poll, delay), self._sleep, self._stop)

    def done(self, ip: str, result: Any = None) -> None:
        """End of a request that ``wait`` released: give the network slot back and note how it went."""
        if self.limiter is None:
            return
        self.limiter.release({self.limiter.key_of(ip): 1})
        if result is not None:
            self.limiter.observe_outcome(ip, getattr(result, "outcome", None), getattr(result, "http_status", None),
                                         getattr(result, "retry_after_seconds", None))


class Gap:
    """Enforces ``seconds`` between the end of one contacting step and the start of the next."""

    def __init__(self, seconds: float, killed: Callable[[], bool] = lambda: False,
                 now: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                 stop_event: Any = None) -> None:
        self.seconds = float(seconds)
        self._killed, self._now, self._sleep, self._stop = killed, now, sleep, stop_event
        self._last: float | None = None

    def mark(self) -> None:
        self._last = self._now()

    def wait(self) -> bool:
        if self.seconds <= 0 or self._last is None:
            return not (self._killed() or (self._stop is not None and self._stop.is_set()))
        return _sleep_until(self._last + self.seconds, self._killed, self._now, self._sleep, self._stop)


def network_key(ip: str) -> str:
    """The /24 of an IPv4 address or the /48 of an IPv6 address, as a short string key.

    An IPv4-mapped IPv6 address (``::ffff:a.b.c.d``) takes the key of the IPv4 address, and a zone id is ignored."""
    if ":" not in ip:
        head, sep, _ = ip.rpartition(".")
        return head if sep else ip
    try:
        addr = ipaddress.IPv6Address(ip.split("%", 1)[0])
    except ValueError:
        return ip
    if addr.ipv4_mapped is not None:
        return network_key(str(addr.ipv4_mapped))
    return "6:" + addr.packed[:6].hex()


def quick_key(ip: str) -> str:
    """``network_key`` for the daemon's loops: the same value for every input; only the plain dotted form is
    handled inline, anything with a colon takes ``network_key``."""
    if ":" in ip:
        return network_key(ip)
    head, sep, _ = ip.rpartition(".")
    return head if sep else ip


class BackoffState:
    """Allowed simultaneous connections to one network. Pure: the caller passes the time.

    ``timeout_threshold`` consecutive timeouts, or one 429/503, halve the limit (never below 1). Further bad
    news within ``settle`` seconds of a halving does not halve again: connections that were already in flight
    when the limit dropped must not push it down twice. After ``recover_after`` quiet seconds the limit grows
    by ``step``, up to ``ceiling``. Only time raises it; a successful reply merely clears the timeout streak.
    A Retry-After holds the network (no new connections) for that long, up to ``max_hold`` seconds. The hold is short by default: a kind scanner needs to stop pressing a network, not
    to leave it alone for as long as one host asked.
    """

    def __init__(self, ceiling: int, *, timeout_threshold: int = 3, recover_after: float = 120.0, step: int = 1,
                 settle: float = 10.0, max_hold: float = DEFAULT_RETRY_AFTER_MAX_HOLD) -> None:
        self.ceiling = max(1, int(ceiling))
        self.timeout_threshold = max(1, int(timeout_threshold))
        self.recover_after = float(recover_after)
        self.step = max(1, int(step))
        self.settle = float(settle)
        self.max_hold = float(max_hold)
        self._limit = self.ceiling
        self._streak = 0
        self._changed: float | None = None      # last halving, then the last step up
        self._halved_at: float | None = None
        self._hold_until = float("-inf")

    def limit(self, now: float) -> int:
        """Connections allowed now (recovery is applied here, from the time that has passed)."""
        if self._limit < self.ceiling and self._changed is not None and self.recover_after > 0:
            periods = int((now - self._changed) // self.recover_after)
            if periods > 0:
                self._limit = min(self.ceiling, self._limit + periods * self.step)
                self._changed = None if self._limit >= self.ceiling else self._changed + periods * self.recover_after
        return self._limit

    def held(self, now: float) -> bool:
        return now < self._hold_until

    def idle(self, now: float) -> bool:
        """Back at full strength with nothing pending: the record can be dropped."""
        return self.limit(now) >= self.ceiling and not self.held(now) and self._streak == 0

    def _halve(self, now: float) -> None:
        self.limit(now)
        self._streak = 0
        if self._halved_at is not None and now - self._halved_at < self.settle:
            return
        self._limit = max(1, self._limit // 2)
        self._halved_at = self._changed = now

    def timed_out(self, now: float) -> None:
        self._streak += 1
        if self._streak >= self.timeout_threshold:
            self._halve(now)

    def throttled(self, now: float, retry_after: float | None = None) -> None:
        """A 429 or 503 from the network."""
        self._halve(now)
        try:
            hold = float(retry_after) if retry_after is not None else 0.0
        except (TypeError, ValueError):
            hold = 0.0
        if math.isfinite(hold) and hold > 0:
            self._hold_until = max(self._hold_until, now + min(hold, self.max_hold))

    def answered(self, now: float) -> None:
        self._streak = 0


class SubnetLimiter:
    """At most ``cap`` simultaneous connections per /24 (IPv4) or /48 (IPv6), lowered per network by back-off.

    ``try_acquire`` takes slots for several networks at once or for none, never above a network's current limit
    (the back-off limit, not the configured cap). ``try_acquire_some`` takes as many of a list of addresses as
    fit and leaves the rest to the caller. A caller that passes a ``ticket`` (from ``ticket``) and is refused
    waits in line: until it is served, no later request touching one of its networks is admitted, so a claim for
    several slots cannot starve behind a stream of single ones. Memory follows the networks in use: counters
    are dropped when they reach zero and back-off records once the network has recovered.
    """

    def __init__(self, cap: int, *, now: Callable[[], float] = time.monotonic,
                 key_of: Callable[[str], str] = network_key, **backoff: Any) -> None:
        self.cap = max(1, int(cap))
        self._now, self.key_of, self._backoff = now, key_of, backoff
        self._active: dict[str, int] = {}
        self._states: dict[str, BackoffState] = {}
        self._lock = threading.Lock()
        self._releases = 0
        self._tickets = 0
        self._waiting: dict[int, frozenset[str]] = {}       # ticket -> networks it is waiting for

    def ticket(self) -> int:
        """A place in line; later tickets are served after earlier ones on the networks they share."""
        with self._lock:
            self._tickets += 1
            return self._tickets

    def withdraw(self, ticket: int | None) -> None:
        """Leave the line (served, gave up or stopped)."""
        if ticket is not None:
            with self._lock:
                self._waiting.pop(ticket, None)

    def _behind_locked(self, ticket: int | None, keys: Iterable[str]) -> bool:
        wanted = set(keys)
        return any((ticket is None or t < ticket) and t != ticket and not wanted.isdisjoint(ks)
                   for t, ks in self._waiting.items())

    def counts(self, ips: Iterable[str]) -> dict[str, int]:
        out: dict[str, int] = {}
        for ip in ips:
            k = self.key_of(ip)
            out[k] = out.get(k, 0) + 1
        return out

    def limit_for(self, ip: str) -> int:
        with self._lock:
            return self._limit_locked(self.key_of(ip), self._now())

    def _limit_locked(self, key: str, now: float) -> int:
        state = self._states.get(key)
        return self.cap if state is None else state.limit(now)

    def in_flight(self, ip: str) -> int:
        with self._lock:
            return self._active.get(self.key_of(ip), 0)

    def tracked(self) -> tuple[int, int]:
        """(networks with connections open, networks with a back-off record): what the limiter keeps in memory."""
        with self._lock:
            return len(self._active), len(self._states)

    def try_acquire(self, counts: Mapping[str, int], ticket: int | None = None, ips: list[str] | None = None,
                    exclusive: bool = False) -> bool:
        """Take the slots without waiting; False (nothing taken) if any network is full, held or has earlier waiters.

        ``ips`` and ``exclusive`` say which addresses the slots are for; only a machine-wide limiter uses them."""
        with self._lock:
            now = self._now()
            fits = not self._behind_locked(ticket, counts)
            for key, n in counts.items():
                state = self._states.get(key)
                if fits and state is not None and state.held(now):
                    fits = False
                if fits and self._active.get(key, 0) + n > self._limit_locked(key, now):
                    fits = False
            if not fits:
                if ticket is not None:
                    self._waiting[ticket] = frozenset(counts)
                return False
            if ticket is not None:
                self._waiting.pop(ticket, None)
            for key, n in counts.items():
                total = self._active.get(key, 0) + n
                self._active[key] = total
                if total > self.cap:
                    _violation(f"network {key} has {total} connections in flight, above the cap of {self.cap}")
            return True

    def adopt(self, counts: Mapping[str, int]) -> None:
        """Count slots that are already in use (a client re-registering after a restart), whatever the limit says."""
        with self._lock:
            for key, n in counts.items():
                if n > 0:
                    self._active[key] = self._active.get(key, 0) + n

    def try_acquire_some(self, ips: list[str], ticket: int | None = None, exclusive: bool = False) -> list[str]:
        """Take a slot for each address that fits under its network's current limit and return those addresses,
        in order; the others are left to the caller. Empty (nothing taken) if no address fits."""
        with self._lock:
            now = self._now()
            keys = [self.key_of(ip) for ip in ips]
            taken: dict[str, int] = {}
            got: list[str] = []
            if not self._behind_locked(ticket, keys):
                for ip, key in zip(ips, keys):
                    state = self._states.get(key)
                    if state is not None and state.held(now):
                        continue
                    if self._active.get(key, 0) + taken.get(key, 0) + 1 <= self._limit_locked(key, now):
                        taken[key] = taken.get(key, 0) + 1
                        got.append(ip)
            if not got:
                if ticket is not None:
                    self._waiting[ticket] = frozenset(keys)
                return []
            if ticket is not None:
                self._waiting.pop(ticket, None)
            for key, n in taken.items():
                self._active[key] = self._active.get(key, 0) + n
            return got

    def try_acquire_some_keyed(self, ips: list[str], keys: list[str],
                               ticket: int | None = None) -> tuple[list[str], dict[str, int]]:
        """``try_acquire_some`` for a caller that has the network key of every address already (``keys[i]`` is the key of
        ``ips[i]``). Returns the addresses taken and the slots taken per network, as ``counts`` would give them."""
        with self._lock:
            now = self._now()
            active, states = self._active, self._states
            taken: dict[str, int] = {}
            got: list[str] = []
            wanted: frozenset[str] | None = None
            if self._waiting or ticket is not None:
                wanted = frozenset(keys)
            if not self._waiting or not self._behind_locked(ticket, wanted):
                for ip, key in zip(ips, keys):
                    state = states.get(key)
                    if state is None:
                        if active.get(key, 0) + taken.get(key, 0) + 1 <= self.cap:
                            taken[key] = taken.get(key, 0) + 1
                            got.append(ip)
                        continue
                    if state.held(now):
                        continue
                    if active.get(key, 0) + taken.get(key, 0) + 1 <= self._limit_locked(key, now):
                        taken[key] = taken.get(key, 0) + 1
                        got.append(ip)
            if not got:
                if ticket is not None and self._waiting.get(ticket) != wanted:
                    self._waiting[ticket] = wanted
                return [], {}
            if ticket is not None:
                self._waiting.pop(ticket, None)
            for key, n in taken.items():
                active[key] = active.get(key, 0) + n
            return got, taken

    def acquire(self, counts: Mapping[str, int], killed: Callable[[], bool] = lambda: False, stop_event: Any = None,
                sleep: Callable[[float], None] = time.sleep, poll: float = _LIMIT_POLL) -> bool:
        """Wait for the slots. False means a stop condition fired first."""
        ticket = self.ticket()
        try:
            while True:
                if killed() or (stop_event is not None and stop_event.is_set()):
                    return False
                if self.try_acquire(counts, ticket):
                    return True
                _nap(poll, sleep, stop_event)
        finally:
            self.withdraw(ticket)

    def release(self, counts: Mapping[str, int], ips: Iterable[str] | None = None) -> None:
        with self._lock:
            for key, n in counts.items():
                left = self._active.get(key, 0) - n
                if left < 0:
                    _violation(f"network {key} released more connections than were taken")
                if left > 0:
                    self._active[key] = left
                else:
                    self._active.pop(key, None)
            self._releases += 1
            if self._releases % _PRUNE_EVERY == 0:
                self._sweep_locked(self._now())

    def _sweep_locked(self, now: float) -> None:
        for key in [k for k, st in self._states.items() if k not in self._active and st.idle(now)]:
            del self._states[key]

    def sweep(self) -> None:
        """Drop the back-off records of networks that have recovered."""
        with self._lock:
            self._sweep_locked(self._now())

    def observe(self, ip: str, *, timeout: bool = False, http_status: int | None = None,
                retry_after: float | None = None) -> None:
        """Report how a connection to ``ip`` ended. Bad news can only lower the limit, never raise it."""
        throttled = http_status in (429, 503)
        key = self.key_of(ip)
        with self._lock:
            now = self._now()
            if timeout or throttled:
                state = self._states.get(key)
                if state is None:
                    state = self._states[key] = BackoffState(self.cap, **self._backoff)
                if throttled:
                    state.throttled(now, retry_after)
                else:
                    state.timed_out(now)
            elif key in self._states:
                self._states[key].answered(now)

    def observe_outcome(self, ip: str, outcome: str | None, http_status: int | None, retry_after: float | None) -> None:
        self.observe(ip, timeout=outcome == "timeout", http_status=http_status, retry_after=retry_after)

    def observe_results(self, results: Iterable[Any]) -> None:
        """ZGrab results (TLS or HTTP): timeouts by their zgrab status, 429/503 by their HTTP status."""
        for r in results:
            ip = getattr(r, "ip", None) or getattr(r, "target_ip", None)
            if not ip:
                continue
            status = getattr(r, "zgrab_status", None) or getattr(r, "status", None)
            self.observe(ip, timeout=status in ("connection-timeout", "io-timeout"), http_status=getattr(r, "http_status", None))


def limiter_for(measurement: Any) -> Any:
    """The per-network limiter that the ``measurement`` section of a configuration asks for: the in-process
    ``SubnetLimiter``, or a client of the machine-wide daemon when ``limiter_socket`` (or ``SCANNER_LIMITER_SOCKET``) is set."""
    path = getattr(measurement, "limiter_socket", None) or os.environ.get("SCANNER_LIMITER_SOCKET")
    if path:
        from scanner.internet.limiterclient import LimiterClient, start_wait_from_env
        client = LimiterClient(path, measurement.max_connections_per_subnet, measurement.min_seconds_between_probes_per_ip)
        client.require(start_wait_from_env())
        return client
    return SubnetLimiter(measurement.max_connections_per_subnet, max_hold=measurement.retry_after_max_hold_seconds)


def split_by_network(items: list[T], ip_of: Callable[[T], str], key_of: Callable[[str], str], cap: int) -> list[list[T]]:
    """Group i holds items i*cap to i*cap+cap-1 of every network, so no group has more than ``cap`` of one network."""
    groups: list[list[T]] = []
    seen: dict[str, int] = {}
    for item in items:
        key = key_of(ip_of(item))
        n = seen.get(key, 0)
        seen[key] = n + 1
        while n // cap >= len(groups):
            groups.append([])
        groups[n // cap].append(item)
    return groups


def split_rounds(items: Iterable[T], ip_of: Callable[[T], str]) -> list[list[T]]:
    """Round i holds the i-th item of every address, so no round contains an address twice."""
    rounds: list[list[T]] = []
    seen: dict[str, int] = {}
    for item in items:
        ip = ip_of(item)
        index = seen.get(ip, 0)
        seen[ip] = index + 1
        if index == len(rounds):
            rounds.append([])
        rounds[index].append(item)
    return rounds


def paced_rounds(items: list[T], ip_of: Callable[[T], str], gap: Gap, run_round: Callable[[list[T]], Any]) -> list[Any]:
    """Run ``run_round`` once per round, waiting out the gap before each. Stops early if a stop condition fires."""
    results: list[Any] = []
    for batch in split_rounds(items, ip_of):
        if not gap.wait():
            break
        results.append(run_round(batch))
        gap.mark()
    return results


class ContactLedger:
    """Thread-safe: when each address was last contacted, so a step can start as soon as its own addresses are due.

    ``mark_all`` covers every address at once (the end of a sweep that touched the whole sample). Addresses
    that are in flight count as contacted until their batch ends.
    """

    def __init__(self, seconds: float, killed: Callable[[], bool] = lambda: False,
                 now: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                 stop_event: Any = None, limiter: SubnetLimiter | None = None,
                 max_wait: float | None = DEFAULT_SUBNET_WAIT_MAX) -> None:
        self.seconds = float(seconds)
        self.max_wait = None if max_wait is None else float(max_wait)
        self._killed, self._now, self._sleep, self._stop = killed, now, sleep, stop_event
        self.limiter = limiter          # a claim also needs room in each network (lock order: ledger, then limiter)
        self._all: float | None = None
        self._last: dict[str, float] = {}
        self._busy: set[str] = set()
        self._lock = threading.Lock()
        self._releases = 0

    def mark_all(self, at: float | None = None) -> None:
        with self._lock:
            self._all = self._now() if at is None else at

    def _due(self, ip: str) -> float:
        last = max(self._last.get(ip, float("-inf")), self._all if self._all is not None else float("-inf"))
        return last + self.seconds

    def ready_at(self, ips: Iterable[str]) -> float:
        with self._lock:
            return max((self._due(ip) for ip in ips), default=float("-inf"))

    def wait(self, ips: Iterable[str]) -> bool:
        """Block until every address is due (no marking). False means a stop condition fired."""
        if self.seconds <= 0:
            return not (self._killed() or (self._stop is not None and self._stop.is_set()))
        deadline = self.ready_at(list(ips))
        return _sleep_until(deadline, self._killed, self._now, self._sleep, self._stop)

    def claim(self, ips: list[str], extra: Callable[[float], bool] | None = None) -> bool:
        """Block until every address is due and none is in flight, then mark them in flight. False on a stop."""
        return self._claim(ips, extra, partial=False) is not None

    def claim_some(self, ips: list[str], extra: Callable[[float], bool] | None = None) -> list[str] | None:
        """Like ``claim`` but takes only the addresses whose network has room under its current limit, and returns
        them; the caller keeps the rest for a later claim. None on a stop. Empty when every address was due and free
        but its network stayed full or held for ``max_wait`` seconds: nothing is claimed and no pause clock starts."""
        return self._claim(ips, extra, partial=True)

    def _take_locked(self, got: list[str], now: float, held: bool = False) -> None:
        """Mark ``got`` in flight; ``held``: they already are, since the claim reserved them."""
        for ip in got:
            last = self._last.get(ip)
            if self.seconds > 0 and last is not None and now - last < self.seconds - 1e-6:
                _violation(f"{ip} contacted {now - last:.3f} s after its last contact, below the pause of {self.seconds:g} s")
            if ip in self._busy and not held:
                _violation(f"{ip} claimed while already in flight")
        self._busy.update(got)

    def _claim(self, ips: list[str], extra: Callable[[float], bool] | None, partial: bool) -> list[str] | None:
        ticket = self.limiter.ticket() if self.limiter is not None else None
        blocked_since: float | None = None      # when the networks first refused a claim that was otherwise ready
        refusals = 0
        try:
            while True:
                if self._killed() or (self._stop is not None and self._stop.is_set()):
                    return None
                ask = leave = False
                with self._lock:
                    now = self._now()
                    free = not any(ip in self._busy for ip in ips)
                    due = self.seconds <= 0 or max((self._due(ip) for ip in ips), default=float("-inf")) <= now
                    if free and due and (extra is None or extra(now)):
                        if self.limiter is None:
                            self._take_locked(ips, now)
                            return list(ips)
                        self._busy.update(ips)      # held back from other threads while the limiter is asked below
                        ask = True
                    else:
                        leave = self.limiter is not None
                    wait = max((self._due(ip) for ip in ips), default=now) - now if free and not due else _SLICE
                if leave:
                    self.limiter.withdraw(ticket)
                if ask:
                    # The limiter may be a daemon behind a socket: ask without holding the ledger lock.
                    got: list[str] = []
                    reason, hint = None, 0.0
                    try:
                        if partial:
                            some = getattr(self.limiter, "try_acquire_some_hint", None)
                            if some is not None:
                                got, reason, hint = some(ips, ticket, exclusive=True)
                            else:
                                got = self.limiter.try_acquire_some(ips, ticket, exclusive=True)
                        else:
                            one = getattr(self.limiter, "try_acquire_hint", None)
                            if one is not None:
                                taken, reason, hint = one(self.limiter.counts(ips), ticket, ips=ips, exclusive=True)
                            else:
                                taken = self.limiter.try_acquire(self.limiter.counts(ips), ticket, ips=ips, exclusive=True)
                            if taken:
                                got = list(ips)
                    finally:
                        with self._lock:
                            self._busy.difference_update(set(ips) - set(got))
                    if got:
                        with self._lock:
                            self._take_locked(got, self._now(), held=True)
                        return got
                    now = self._now()
                    wait = _SLICE
                    refusals += 1
                    if _unreachable(self.limiter):
                        # An absent daemon is not a busy network: it does not count against max_wait.
                        blocked_since = None
                        wait = _retry_in(self.limiter)
                    else:
                        wait = hint_delay(reason, hint, refusals - 1, wait)
                        if partial and self.max_wait is not None:
                            if blocked_since is None:
                                blocked_since = now
                            if now - blocked_since >= self.max_wait:
                                return []
                            wait = min(wait, max(blocked_since + self.max_wait - now, 0.01))
                _nap(min(_SLICE, max(wait, 0.01)), self._sleep, self._stop)
        finally:
            if self.limiter is not None:
                self.limiter.withdraw(ticket)

    def release(self, ips: list[str]) -> None:
        with self._lock:
            end = self._now()
            for ip in ips:
                self._last[ip] = end
                self._busy.discard(ip)
            self._releases += 1
            if self._releases % _PRUNE_EVERY == 0:
                self._prune(end)
        if self.limiter is not None:
            self.limiter.release(self.limiter.counts(ips), ips=ips)

    def _prune(self, now: float) -> None:
        """Forget addresses whose pause has passed: an absent address is due at once."""
        self._last = {ip: at for ip, at in self._last.items() if at + self.seconds > now or ip in self._busy}

    def observe(self, results: Iterable[Any]) -> None:
        """Pass finished ZGrab results to the limiter so a struggling network gets fewer connections."""
        if self.limiter is not None:
            self.limiter.observe_results(results)


def paced_batches(items: list[T], ip_of: Callable[[T], str], ledger: ContactLedger,
                  run_batch: Callable[[list[T]], Any], *, batch_size: int, workers: int = 1,
                  extra: Callable[[list[T]], Callable[[float], bool] | None] | None = None,
                  group_of: Callable[[T], Any] | None = None,
                  reuse: Callable[[list[T]], Any] | None = None,
                  on_skip: Callable[[list[T]], Any] | None = None) -> list[Any]:
    """Like ``paced_rounds`` but each batch waits only for its own addresses, and up to ``workers`` run at once.

    Batches are the rounds of ``split_rounds`` cut into ``batch_size`` pieces, so their composition never depends
    on timing. Results come back in batch order. ``extra`` may add a per-batch admission check (see overlap.py).
    Stops starting new batches once a stop condition fires.

    ``group_of`` keeps every batch within one group (the port, for ZGrab2): the groups are batched one after the other
    in ascending order. ``reuse(batch)`` returns the stored result of a batch that was already run by an earlier
    attempt, or None; such a batch contacts nothing, so it neither claims its addresses nor starts the pause clock.

    A batch whose networks stay full or held for the ledger's ``max_wait`` is put back at the end of the queue once.
    If it is still refused after that, it is not run: ``on_skip(batch)`` is called with its targets and its addresses
    keep their pause clocks untouched.
    """
    from concurrent.futures import ThreadPoolExecutor

    size = max(1, batch_size)
    if group_of is None:
        rounds = split_rounds(items, ip_of)
    else:
        by_group: dict[Any, list[T]] = {}
        for item in items:
            by_group.setdefault(group_of(item), []).append(item)
        rounds = [r for key in sorted(by_group) for r in split_rounds(by_group[key], ip_of)]
    if ledger.limiter is not None:       # a batch holds at most `cap` addresses of one network, whatever the timing
        rounds = [g for r in rounds for g in split_by_network(r, ip_of, ledger.limiter.key_of, ledger.limiter.cap)]
    batches = [r[i:i + size] for r in rounds for i in range(0, len(r), size)]
    if not batches:
        return []
    results: dict[tuple[int, int], Any] = {}        # (batch, part) -> result; a batch cut by back-off runs in parts
    take = threading.Lock()
    pending = deque((i, 0, batch, False) for i, batch in enumerate(batches))       # (batch, part, targets, deferred once)
    failed = threading.Event()        # one batch raised: start nothing new, let the error reach the stage

    def worker() -> None:
        while not failed.is_set():
            with take:
                if not pending:
                    return
                i, part, batch, deferred = pending.popleft()
            if part == 0 and reuse is not None:
                kept = reuse(batch)
                if kept is not None:
                    results[(i, 0)] = kept
                    continue
            ips = [ip_of(t) for t in batch]
            if ledger.limiter is None:
                got = list(ips) if ledger.claim(ips, extra(batch) if extra else None) else None
            else:
                got = ledger.claim_some(ips, extra(batch) if extra else None)
            if got is None:
                return
            if not got:                     # the networks stayed busy for the whole wait
                if not deferred:
                    with take:
                        pending.append((i, part, batch, True))
                elif on_skip is not None:
                    on_skip(batch)
                continue
            if len(got) < len(ips):         # the network's limit fell: run what fits now, the rest when there is room
                rest = list(got)
                head, tail = [], []
                for t in batch:
                    ip = ip_of(t)
                    if ip in rest:
                        rest.remove(ip)
                        head.append(t)
                    else:
                        tail.append(t)
                with take:
                    pending.appendleft((i, part + 1, tail, deferred))
                batch, ips = head, got
            try:
                results[(i, part)] = run_batch(batch)
            except BaseException:
                failed.set()
                raise
            finally:
                ledger.release(ips)

    workers = max(1, min(workers, len(batches)))
    if workers == 1:
        worker()
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for f in [pool.submit(worker) for _ in range(workers)]:
                f.result()
    return [results[key] for key in sorted(results)]
