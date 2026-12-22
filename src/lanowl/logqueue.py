"""Log lines waiting for the owl, and what it has already judged (the router's log, wanwatch.py; the
servers', hostlog.py).

The owl cannot always take a line as it comes: it is busy, in the pause after its last read, or its
answer fails. The line waits here, up to a day, and is asked about later.

What it judged is remembered by SHAPE, the line without its numbers, so one condition is one question
and not one per line. For as long as it goes on, never for good:
  - a line it called a problem is told once while it keeps coming; quiet for AGAIN_S and back, it is
    another event, told again;
  - a line it called fine is asked about again after FINE_S, or when it comes OFTEN times as many
    times as when it was judged: one failed login is a typing mistake, ten are not. The question then
    says how many there were, those that came while the owl was reading included."""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable

MAX = 400            # lines waiting, at most
KEEP_S = 86400       # ...and for how long: older, they are no news
FINE_S = 86400
AGAIN_S = 3600
OFTEN = 10
SHAPES = 500         # shapes remembered, at most

WAITING, ASKED, FINE, TOLD = range(4)


@dataclass
class _Shape:
    first: float
    last: float
    state: int = WAITING
    seen: int = 0        # lines of it since `first`
    judged_at: float = 0.0
    judged_n: int = 0    # ...and how many there were when the owl was asked
    late: tuple = ()     # the last line of it that came while the owl was reading

    def over(self, now: float) -> bool:
        """What the owl said of it no longer covers a line that comes now."""
        return (self.state == FINE and now - self.judged_at >= FINE_S
                or self.state == TOLD and now - self.last >= AGAIN_S)


def _pick(rows: list, n: int, rank: Callable) -> list:
    """`n` of these, given in the order they are wanted: the lowest rank first, but a quarter of the
    room is the others' when they need it — a flood of one kind must not hide the other for good."""
    rows = sorted(rows, key=rank)
    if len(rows) <= n:
        return rows
    top = [r for r in rows if rank(r) == rank(rows[0])]
    rest = rows[len(top):]
    k = max(min(len(rest), n // 4), n - len(top))
    return top[:n - k] + rest[:k]


class LogQueue:
    """`shape` of a line -> its identity; `rank` -> which the owl reads first (the lowest) when there are
    more than one question takes. A line is whatever the caller reads: a string, a router's row."""

    def __init__(self, shape: Callable, rank: Callable = lambda line: 0):
        self.shape, self.rank = shape, rank
        self.rows: list = []             # [(when it came, line)], oldest first
        self._shapes: dict = {}

    def __bool__(self) -> bool:
        return bool(self.rows)

    def clear(self):
        """The model is switched off: the hours off are not replayed."""
        self.rows = []
        self._shapes = {k: s for k, s in self._shapes.items() if s.state != WAITING}

    def add(self, lines: list, now: float):
        for ln in lines:
            k = self.shape(ln)
            s = self._shapes.get(k)
            if s is None or s.over(now):
                self._shapes.pop(k, None)              # back at the end: the oldest are forgotten first
                s = self._shapes[k] = _Shape(now, now)
            s.seen, s.last = s.seen + 1, now
            if s.state == FINE and s.seen >= OFTEN * s.judged_n:
                s.state = WAITING
            if s.state == WAITING:
                self.rows.append((now, ln))
            elif s.state == ASKED:
                s.late = (now, ln)
        self._trim(now)

    def _trim(self, now: float):
        """A shape being asked about, and what is a day old, no longer waits; over MAX, one line a
        shape is kept, by rank: whoever knocks chooses how many lines that writes."""
        def waits(ln):
            s = self._shapes.get(self.shape(ln))
            return s is None or s.state == WAITING
        rows = [r for r in self.rows if now - r[0] < KEEP_S and waits(r[1])]
        if len(rows) > MAX:
            rows = list({self.shape(r[1]): r for r in rows}.values())
            rows = sorted(_pick(rows[::-1], MAX, lambda r: self.rank(r[1])), key=lambda r: r[0])   # the newest
        self.rows = rows
        if len(self._shapes) > SHAPES:
            self._shapes = dict(list(self._shapes.items())[-SHAPES // 2:])

    def take(self, n: int, now: float) -> list:
        """At most `n` of the waiting lines, in their order: one of each shape first, so a line written
        a hundred times does not take the place of the one written once. They are being asked about."""
        first, more, seen = [], [], set()
        for i, (_, ln) in enumerate(self.rows):
            k = self.shape(ln)
            (more if k in seen else first).append(i)
            seen.add(k)
        first = _pick(first, n, lambda i: self.rank(self.rows[i][1]))
        room = n - len(first)
        out = [self.rows[i] for i in sorted(first + (more[-room:] if room else []))]
        for k in {self.shape(ln) for _, ln in out}:
            s = self._shapes.setdefault(k, _Shape(now, now, seen=1))
            s.state, s.judged_n, s.late = ASKED, s.seen, ()
        self._trim(now)
        return out

    def words(self, rows: list) -> list:
        """The lines of `rows` for the question, each shape's first with how many there were when that
        is more than the question shows."""
        shown: dict = {}
        for _, ln in rows:
            k = self.shape(ln)
            shown[k] = shown.get(k, 0) + 1
        out = []
        for _, ln in rows:
            s, n = self._shapes.get(self.shape(ln)), shown.pop(self.shape(ln), 0)
            out.append((ln, f"   ({s.seen} lines like this since {time.strftime('%H:%M', time.localtime(s.first))})"
                        if n and s is not None and s.seen > n else ""))
        return out

    def _set(self, rows: list, state: int, now: float):
        for k in {self.shape(ln) for _, ln in rows}:
            s = self._shapes.get(k)
            if s is not None:
                s.state, s.judged_at = state, now

    def back(self, rows: list, now: float):
        """No answer: they wait again."""
        self._set(rows, WAITING, now)
        self.rows = rows + self.rows
        self._trim(now)

    def judged(self, rows: list, problem: bool, now: float):
        self._set(rows, TOLD if problem else FINE, now)
        for k in {self.shape(ln) for _, ln in rows}:
            s = self._shapes.get(k)
            if s is not None and not problem and s.late and s.seen >= OFTEN * s.judged_n:
                s.state = WAITING          # fine for the few it read: many more came meanwhile
                self.rows.append(s.late)
