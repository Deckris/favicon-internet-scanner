"""Which exceptions make a stage worker exit with code 77 (parked, no attempt used): all four limiter exceptions, matched by
class, by the name of a class in the hierarchy, and by the name in a recorded error text."""
import json
from pathlib import Path

import pytest

from scanner.internet import __main__ as cli
from scanner.internet import coordinator, limiterclient, pipeline
from scanner.internet.config import load_config
from scanner.internet.limiterclient import LimiterClosed, LimiterOutage, LimiterRefused, LimiterUnavailable
from tests.test_coordinator import _worker_args
from tests.test_limiter_gaps import NET_A, NET_B, FailingFactory, _real_favicon_stage, _stage_cfg
from tests.test_scale import _cfg


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.setenv("SCANNER_LIMITER_START_WAIT", "0")
    limiterclient.reset_failures()
    yield
    limiterclient.reset_failures()


@pytest.fixture
def worker(tmp_path):
    path = _cfg(tmp_path, sample={"fraction": 0.0001, "seed": 4, "shards": 3})
    cfg = load_config(path)
    return lambda stage: _worker_args(path, cfg, stage)[0]


def raising(monkeypatch, exc):
    def run(*a, **k):
        raise exc
    monkeypatch.setattr(pipeline, "run", run)
    monkeypatch.setattr(pipeline, "run_favicon_only", run)


class SubRefused(LimiterRefused):
    pass


class SubUnavailable(LimiterUnavailable):
    pass


class LimiterRefused_(RuntimeError):        # a copy of the class from another process: same name, no shared base
    pass


LimiterRefused_.__name__ = "LimiterRefused"


class LimiterClosed_(RuntimeError):
    pass


LimiterClosed_.__name__ = "LimiterClosed"


def chained():
    try:
        raise LimiterRefused("refused")
    except LimiterRefused as inner:
        outer = RuntimeError("wrapper")
        outer.__cause__ = inner
        return outer


@pytest.mark.parametrize("stage", ["network", "favicon"])
@pytest.mark.parametrize("make, code", [
    (lambda: LimiterOutage("unreachable"), 77),
    (lambda: LimiterUnavailable("no daemon"), 77),
    (lambda: LimiterRefused("refused"), 77),
    (lambda: LimiterClosed("closed"), 3),
    (lambda: SubRefused("refused"), 77),
    (lambda: SubUnavailable("no daemon"), 77),
    (lambda: LimiterRefused_("from elsewhere"), 77),
    (lambda: LimiterClosed_("from elsewhere"), 3),
    (chained, 77),
    (lambda: ExceptionGroup("g", [LimiterRefused("a"), LimiterOutage("b")]), 77),
    (lambda: ExceptionGroup("g", [LimiterRefused("a"), ValueError("b")]), 3),
    (lambda: RuntimeError("boom"), 3),
    (lambda: ValueError("boom"), 3),
    (lambda: OSError("boom"), 3),
    (lambda: RuntimeError("mentions LimiterRefused in text"), 3),
])
def test_exception_that_ends_the_worker(worker, monkeypatch, stage, make, code):
    raising(monkeypatch, make())
    assert cli.main(worker(stage)) == code


def test_a_limiter_exception_next_to_another_recorded_failure_is_not_77(worker, monkeypatch):
    limiterclient.note_failure("other")
    raising(monkeypatch, LimiterRefused("refused"))
    assert cli.main(worker("network")) == 3


@pytest.mark.parametrize("name", limiterclient.LIMITER_STOP_NAMES)
@pytest.mark.parametrize("stage, key", [("network", "run"), ("favicon", "favicon")])
def test_recorded_error_text_of_an_unfinished_stage(worker, monkeypatch, name, stage, key):
    def unfinished(c, run_dir=None, **kw):
        directory = Path(run_dir) if run_dir is not None else Path(c.output_dir) / kw["run_id"]
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "manifest.json").write_text(json.dumps({"stage_errors": {key: f"{name}: stage ended"}}))
        return directory
    monkeypatch.setattr(pipeline, "run", unfinished)
    monkeypatch.setattr(pipeline, "run_favicon_only", unfinished)
    assert cli.main(worker(stage)) == coordinator.EXIT_LIMITER == 77


def test_recorded_text_mixed_with_another_error_is_5(worker, monkeypatch):
    def unfinished(c, run_dir=None, **kw):
        directory = Path(run_dir) if run_dir is not None else Path(c.output_dir) / kw["run_id"]
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "manifest.json").write_text(json.dumps({"stage_errors": {"a": "LimiterRefused: x", "b": "ValueError: y"}}))
        return directory
    monkeypatch.setattr(pipeline, "run", unfinished)
    assert cli.main(worker("network")) == 5


def test_worker_failure_text_naming_refused_or_closed_is_not_counted_as_another_cause():
    assert limiterclient.names_limiter_stop("LimiterRefused: refused")
    assert not limiterclient.names_limiter_stop("LimiterClosed: closed")
    assert not limiterclient.names_limiter_stop("ValueError: x")


def test_every_real_limiter_class_is_found_by_class_and_by_name():
    for cls in (LimiterOutage, LimiterUnavailable, LimiterRefused, SubRefused, SubUnavailable):
        assert limiterclient.limiter_stop_name(cls("x")) in limiterclient.LIMITER_STOP_NAMES
    assert limiterclient.limiter_stop_name(ValueError("x")) is None


def test_a_closed_client_is_an_ordinary_error_although_it_is_a_kind_of_outage():
    assert issubclass(LimiterClosed, LimiterOutage)
    assert limiterclient.limiter_stop_name(LimiterClosed("x")) is None
    assert limiterclient.limiter_stop_name(LimiterClosed_("x")) is None
    wrapped = RuntimeError("w")
    wrapped.__cause__ = LimiterClosed("x")
    assert limiterclient.limiter_stop_name(wrapped) is None


def test_a_group_with_members_that_are_not_exceptions_does_not_raise():
    class Odd(Exception):
        exceptions = [1, "x"]
    assert limiterclient.limiter_stop_name(Odd("x")) is None


@pytest.mark.timeout(20)
def test_a_cause_cycle_ends_the_walk():
    a, b = RuntimeError("a"), RuntimeError("b")
    a.__cause__, b.__cause__ = b, a
    assert limiterclient.limiter_stop_name(a) is None


@pytest.mark.parametrize("exc, other_is_set, code", [
    (LimiterRefused, False, 77),
    (LimiterOutage, False, 77),
    (LimiterClosed, True, 5),
    (ValueError, True, 5),
])
def test_favicon_worker_failures_are_split_by_whether_the_limiter_caused_them(tmp_path, monkeypatch, exc, other_is_set, code):
    """A worker failure that names a refused client is a limiter failure like an outage, so the stage is parked and no
    attempt is used; a closed client or any other error is not."""
    cfg, argv, run_dir = _stage_cfg(tmp_path)
    seen = _real_favicon_stage(monkeypatch, run_dir, FailingFactory(limiter_nets=[NET_A, NET_B], limiter_exc=exc))
    assert cli.main(argv) == code
    errors = seen["manifest"]["stage_errors"]
    assert errors["favicon_workers"].startswith("2 favicon worker process(es) failed")
    assert ("favicon_workers_other" in errors) is other_is_set
