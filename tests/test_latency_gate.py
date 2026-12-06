from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from netchange.configs import NetworkState
from netchange.intent import Intent
from netchange.latency import FlowLatencyProfile, LatencyProfile, TwinLatencyChecker
from netchange.pipeline import Pipeline, PipelineConfig
from netchange.topology import load_topology
from netchange.verify import CheckResult, Verdict, Verifier

ROOT = Path(__file__).resolve().parents[1]


class FakeVerifier:
    def verify(self, _candidate):
        return Verdict("candidate-snapshot", [CheckResult("parse", "parse", True)])

    def check_intent(self, *_args):
        return []


class FakeLatencyChecker:
    def __init__(self, status):
        self.status = status

    def check(self, _verifier, _snapshot):
        return {"status": self.status, "reason": self.status}


def _pipeline(latency_status):
    topo = load_topology(ROOT / "network")
    return Pipeline(
        topo=topo,
        invariants={},
        verifier=FakeVerifier(),
        lab=None,
        config=PipelineConfig(lint=False, latency_required=True),
        latency_checker=FakeLatencyChecker(latency_status),
    )


@pytest.mark.parametrize("status,accepted", [
    ("breached", False),
    ("passed", True),
    ("inconclusive", False),
])
def test_required_latency_gate_blocks_everything_except_pass(status, accepted):
    state = NetworkState({("core1", "frr.conf"): "before\n"})
    candidate = state.with_file("core1", "frr.conf", "after\n")
    att = _pipeline(status).check("baseline", state, candidate, intent=None)

    assert att.accepted is accepted
    assert att.latency_evidence["status"] == status
    assert any(item["kind"] == "latency" for item in att.failures) is (not accepted)


def test_local_twin_latency_checker_builds_native_scenario_and_converts_units(monkeypatch):
    topo = load_topology(ROOT / "network")
    flow = FlowLatencyProfile(id="https-flow", src="hq-pc", dst="web1", ports="tcp/443",
                              offered_bps=4000, budget_ms=25)
    profile = LatencyProfile(
        profile_id="unit-test", status="illustrative_unvalidated", endpoint="http://127.0.0.1:8000",
        checkpoint_sha256="29eacd5a27b6308fd81cb5de65445875854d6a9093c1547423f06373b4e025df",
        seconds_per_native_unit=0.1, packet_size_bits=1040, link_capacity_bps=200000,
        queue_buffer_bits=31200, flows=(flow,),
    )
    checker = TwinLatencyChecker(topo, profile)
    route = ("hq-pc", "hq", "core1", "dc", "web1")

    class TraceVerifier:
        def flow_routes(self, *_args):
            return [route]

    seen = {}

    def predict(payload):
        seen.update(payload)
        return {"model": "route_net_fermi", "units": "native",
                "checkpoint_sha256": "29eacd5a27b6308fd81cb5de65445875854d6a9093c1547423f06373b4e025df",
                "flows": [
            {"flow_id": "https-flow", "status": "predicted", "route": list(route), "mean_delay": 0.2}
        ]}

    monkeypatch.setattr(checker, "_predict", predict)
    result = checker.check(TraceVerifier(), "candidate-snapshot")

    flow_input = seen["scenario"]["flows"][0]
    assert result["status"] == "passed"
    assert result["flows"][0]["predicted_ms"] == pytest.approx(20)
    assert flow_input["traffic"]["bit_rate"] == pytest.approx(400)
    assert flow_input["traffic"]["packet_size_bits"] == 1040
    assert ("hq", "core1") in {(link["src"], link["dst"]) for link in seen["scenario"]["links"]}


def test_ambiguous_routes_are_inconclusive_without_calling_twin(monkeypatch):
    topo = load_topology(ROOT / "network")
    profile = LatencyProfile(
        profile_id="unit-test", status="illustrative_unvalidated", endpoint="http://127.0.0.1:8000",
        checkpoint_sha256="29eacd5a27b6308fd81cb5de65445875854d6a9093c1547423f06373b4e025df",
        seconds_per_native_unit=0.1, packet_size_bits=1040, link_capacity_bps=200000,
        queue_buffer_bits=31200,
        flows=(FlowLatencyProfile(id="flow", src="hq-pc", dst="web1", ports="tcp/443",
                                  offered_bps=4000, budget_ms=30),),
    )
    checker = TwinLatencyChecker(topo, profile)

    class AmbiguousVerifier:
        def flow_routes(self, *_args):
            return [("hq-pc", "hq", "core1", "dc", "web1"),
                    ("hq-pc", "hq", "core2", "dc", "web1")]

    def unexpected(_payload):
        raise AssertionError("ambiguous candidate route must not be sent to the twin")

    monkeypatch.setattr(checker, "_predict", unexpected)
    result = checker.check(AmbiguousVerifier(), "candidate-snapshot")
    assert result["status"] == "inconclusive"
    assert "exactly one" in result["reason"]


def test_unexpected_checkpoint_is_inconclusive(monkeypatch):
    topo = load_topology(ROOT / "network")
    profile = LatencyProfile(
        profile_id="unit-test", status="illustrative_unvalidated", endpoint="http://127.0.0.1:8000",
        checkpoint_sha256="29eacd5a27b6308fd81cb5de65445875854d6a9093c1547423f06373b4e025df",
        seconds_per_native_unit=0.1, packet_size_bits=1040,
        link_capacity_bps=200000, queue_buffer_bits=31200,
        flows=(FlowLatencyProfile(id="flow", src="hq-pc", dst="web1", ports="tcp/443",
                                  offered_bps=4000, budget_ms=30),),
    )
    checker = TwinLatencyChecker(topo, profile)

    class TraceVerifier:
        def flow_routes(self, *_args):
            return [("hq-pc", "hq", "core1", "dc", "web1")]

    monkeypatch.setattr(checker, "_predict", lambda _payload: {
        "model": "route_net_fermi", "units": "native", "checkpoint_sha256": "0" * 64,
        "flows": [],
    })
    result = checker.check(TraceVerifier(), "candidate-snapshot")
    assert result["status"] == "inconclusive"
    assert "checkpoint SHA-256" in result["reason"]


@pytest.mark.parametrize("flow_field", ["offered_bps", "budget_ms"])
def test_profile_rejects_nonfinite_flow_numbers(flow_field):
    values = {"id": "f", "src": "hq-pc", "dst": "web1", "ports": "tcp/443",
              "offered_bps": 4000, "budget_ms": 30}
    values[flow_field] = float("inf")
    with pytest.raises(ValidationError):
        FlowLatencyProfile(**values)


@pytest.mark.parametrize("profile_field", ["seconds_per_native_unit", "link_capacity_bps"])
def test_profile_rejects_nonfinite_scale_and_capacity(profile_field):
    values = {"profile_id": "unit-test", "status": "illustrative_unvalidated",
              "endpoint": "http://127.0.0.1:8000",
              "checkpoint_sha256": "29eacd5a27b6308fd81cb5de65445875854d6a9093c1547423f06373b4e025df",
              "seconds_per_native_unit": 0.1, "packet_size_bits": 1040,
              "link_capacity_bps": 200000, "queue_buffer_bits": 31200,
              "flows": [{"id": "f", "src": "hq-pc", "dst": "web1", "ports": "tcp/443",
                         "offered_bps": 4000, "budget_ms": 30}]}
    values[profile_field] = float("inf")
    with pytest.raises(ValidationError):
        LatencyProfile(**values)


def test_route_extraction_rejects_mixed_accepted_and_rejected_traces():
    topo = load_topology(ROOT / "network")
    good = SimpleNamespace(disposition="ACCEPTED", hops=[
        SimpleNamespace(node=name) for name in ("hq-pc", "hq", "core1", "dc", "web1")
    ])
    blocked = SimpleNamespace(disposition="DENIED", hops=[SimpleNamespace(node="hq")])
    row = SimpleNamespace(Forward_Traces=(good, blocked), Reverse_Traces=(good,))
    verifier = Verifier.__new__(Verifier)
    verifier.topo = topo
    verifier.bf = SimpleNamespace(q=SimpleNamespace(bidirectionalTraceroute=lambda **_kwargs: None))
    verifier._q = lambda *_args: SimpleNamespace(itertuples=lambda: (item for item in (row,)))

    with pytest.raises(ValueError, match="non-accepted"):
        verifier.flow_routes("snapshot", "hq-pc", "web1", "tcp/443")


@pytest.mark.parametrize("latency_status,expected_outcome", [
    ("breached", "rejected"),
    ("inconclusive", "rejected"),
    ("passed", "applied"),
])
def test_pipeline_gate_blocks_approval_and_lab_push_unless_passes(
    tmp_path, latency_status, expected_outcome
):
    topo = load_topology(ROOT / "network")
    state = NetworkState({("core1", "frr.conf"): "before\n"})
    candidate = state.with_file("core1", "frr.conf", "after\n")
    callback_calls, push_calls = [], []

    class RunVerifier(FakeVerifier):
        def load(self, *_args):
            return "baseline"

    class Generator:
        name = "template"

        def start(self, *_args):
            pass

        def generate(self, *_args):
            return candidate, "test fixture"

    class Lab:
        def push(self, *_args, **_kwargs):
            push_calls.append(True)

        def wait_converged(self, **_kwargs):
            return True, 0.0

    pipe = Pipeline(
        topo=topo,
        invariants={},
        verifier=RunVerifier(),
        lab=Lab(),
        config=PipelineConfig(latency_required=True, approval="interactive", post_checks=False,
                              rollback=False),
        generator=Generator(),
        latency_checker=FakeLatencyChecker(latency_status),
        audit_dir=tmp_path,
    )
    intent = Intent(
        status="ok", kind="set_ospf_cost", router="core1", interface="eth1", cost=20
    )

    record = pipe.run("fixture", state, intent=intent,
                      approve=lambda *_args: callback_calls.append(True) or True)

    assert record.outcome == expected_outcome, record.reason
    assert bool(callback_calls) is (latency_status == "passed")
    assert bool(push_calls) is (latency_status == "passed")
