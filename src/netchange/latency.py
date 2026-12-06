"""Fail-closed, pilot-only latency checks backed by the local RouteNet-Fermi service."""

from __future__ import annotations

import json
import math
from itertools import pairwise
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .topology import Topology


class FlowLatencyProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, allow_inf_nan=False)

    id: str
    src: str
    dst: str
    ports: str
    offered_bps: float = Field(gt=0)
    budget_ms: float = Field(gt=0)


class LatencyProfile(BaseModel):
    """Explicit assumptions for a pilot; these are not inferred from firewall intents."""

    model_config = ConfigDict(extra="forbid", frozen=True, allow_inf_nan=False)

    profile_id: str
    status: str
    endpoint: str
    model: str = "route_net_fermi"
    checkpoint_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    seconds_per_native_unit: float = Field(gt=0)
    packet_size_bits: int = Field(gt=0)
    link_capacity_bps: float = Field(gt=0)
    queue_buffer_bits: int = Field(ge=0)
    flows: tuple[FlowLatencyProfile, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique_flow_ids(self) -> LatencyProfile:
        if len({flow.id for flow in self.flows}) != len(self.flows):
            raise ValueError("latency profile flow IDs must be unique")
        return self


class TwinLatencyChecker:
    """Predict candidate end-to-end flow delays; missing evidence is inconclusive."""

    def __init__(self, topo: Topology, profile: LatencyProfile, timeout_seconds: float = 2.0):
        self.topo = topo
        self.profile = profile
        self.timeout_seconds = timeout_seconds

    @classmethod
    def from_yaml(cls, topo: Topology, path: str | Path) -> TwinLatencyChecker:
        raw = yaml.safe_load(Path(path).read_text())
        return cls(topo, LatencyProfile.model_validate(raw))

    def check(self, verifier, snapshot: str) -> dict:
        """Return JSON-ready per-flow evidence. Every non-pass status blocks the pipeline."""
        evidence = {
            "status": "inconclusive",
            "profile_id": self.profile.profile_id,
            "profile_status": self.profile.status,
            "snapshot": snapshot,
            "model": self.profile.model,
            "expected_checkpoint_sha256": self.profile.checkpoint_sha256,
            "units": "native",
            "seconds_per_native_unit": self.profile.seconds_per_native_unit,
            "delay_boundary": "one-way source-host-to-destination-host model path",
            "flows": [],
        }
        paths = {}
        for flow in self.profile.flows:
            try:
                candidates = verifier.flow_routes(snapshot, flow.src, flow.dst, flow.ports)
            except Exception as error:  # noqa: BLE001 - unavailable traces fail closed
                evidence["reason"] = f"route lookup failed for {flow.id}: {type(error).__name__}: {error}"
                return evidence
            if len(candidates) != 1:
                evidence["reason"] = (
                    f"flow {flow.id} has {len(candidates)} candidate routes; exactly one is required"
                )
                evidence["flows"].append({"id": flow.id, "status": "inconclusive", "routes": candidates})
                return evidence
            paths[flow.id] = tuple(candidates[0])
            if len(set(paths[flow.id])) != len(paths[flow.id]):
                evidence["reason"] = f"flow {flow.id} candidate route repeats a node"
                evidence["flows"].append({"id": flow.id, "status": "inconclusive",
                                          "route": list(paths[flow.id])})
                return evidence
            if not self._route_is_in_topology(paths[flow.id]):
                evidence["reason"] = f"flow {flow.id} candidate route contains an unsupported directed hop"
                evidence["flows"].append({"id": flow.id, "status": "inconclusive",
                                          "route": list(paths[flow.id])})
                return evidence

        try:
            payload = self._scenario_payload(paths)
            result = self._predict(payload)
        except Exception as error:  # noqa: BLE001 - unavailable or invalid prediction fails closed
            evidence["reason"] = f"twin prediction unavailable: {type(error).__name__}: {error}"
            return evidence

        if not isinstance(result, dict):
            evidence["reason"] = "twin response was not a JSON object"
            return evidence
        if result.get("model") != self.profile.model or result.get("units") != "native":
            evidence["reason"] = "twin response model or units did not match the frozen profile"
            return evidence
        if self.profile.checkpoint_sha256 and result.get("checkpoint_sha256") != self.profile.checkpoint_sha256:
            evidence["reason"] = "twin checkpoint SHA-256 did not match the frozen profile"
            evidence["actual_checkpoint_sha256"] = result.get("checkpoint_sha256")
            return evidence
        evidence["actual_checkpoint_sha256"] = result.get("checkpoint_sha256")
        predictions = result.get("flows")
        if not isinstance(predictions, list) or len(predictions) != len(self.profile.flows):
            evidence["reason"] = "twin response flow count did not match the latency profile"
            return evidence
        by_id = {}
        for prediction in predictions:
            if not isinstance(prediction, dict) or prediction.get("flow_id") in by_id:
                evidence["reason"] = "twin response has malformed or duplicate flow IDs"
                return evidence
            by_id[prediction.get("flow_id")] = prediction
        if set(by_id) != {flow.id for flow in self.profile.flows}:
            evidence["reason"] = "twin response flow IDs did not match the latency profile"
            return evidence

        all_passed = True
        for flow in self.profile.flows:
            prediction = by_id[flow.id]
            expected_route = list(paths[flow.id])
            if prediction.get("status") != "predicted" or prediction.get("route") != expected_route:
                evidence["flows"].append({
                    "id": flow.id, "status": "inconclusive", "route": expected_route,
                    "twin_status": prediction.get("status"), "twin_route": prediction.get("route"),
                    "budget_ms": flow.budget_ms,
                })
                all_passed = False
                continue
            native_delay = prediction.get("mean_delay")
            if isinstance(native_delay, bool) or not isinstance(native_delay, (int, float)) \
                    or not math.isfinite(native_delay) or native_delay <= 0:
                evidence["flows"].append({"id": flow.id, "status": "inconclusive", "route": expected_route,
                                          "budget_ms": flow.budget_ms, "reason": "invalid delay"})
                all_passed = False
                continue
            delay_ms = native_delay * self.profile.seconds_per_native_unit * 1000
            status = "passed" if delay_ms <= flow.budget_ms else "breached"
            all_passed &= status == "passed"
            evidence["flows"].append({
                "id": flow.id, "status": status, "route": expected_route,
                "predicted_ms": delay_ms, "budget_ms": flow.budget_ms,
                "offered_bps": flow.offered_bps,
            })
        evidence["status"] = "passed" if all_passed and len(evidence["flows"]) == len(self.profile.flows) else (
            "breached" if any(item["status"] == "breached" for item in evidence["flows"]) else "inconclusive"
        )
        if evidence["status"] != "passed":
            failed = [f"{item['id']}={item['status']}" for item in evidence["flows"] if item["status"] != "passed"]
            evidence["reason"] = ", ".join(failed)
        return evidence

    def _scenario_payload(self, paths: dict[str, tuple[str, ...]]) -> dict:
        seconds = self.profile.seconds_per_native_unit
        link_capacity = self.profile.link_capacity_bps * seconds
        directed_edges = set()
        for a, _ia, b, _ib in self.topo.links:
            directed_edges.update(((a, b), (b, a)))
        for host, info in self.topo.hosts.items():
            directed_edges.update(((host, info.router), (info.router, host)))
        links = [
            {"src": src, "dst": dst, "capacity_bits_per_time_unit": link_capacity,
             "scheduling_policy": "FIFO",
             "queues": [{"buffer_bits": self.profile.queue_buffer_bits, "tos": [0], "weight": 0.0}]}
            for src, dst in sorted(directed_edges)
        ]
        flows = []
        for item in self.profile.flows:
            route = paths[item.id]
            flows.append({
                "id": item.id, "src": item.src, "dst": item.dst, "route": list(route), "tos": 0,
                "traffic": {"kind": "constant", "bit_rate": item.offered_bps * seconds,
                            "packet_size_bits": self.profile.packet_size_bits},
            })
        return {
            "model": self.profile.model,
            "scenario": {"units": "native", "routing_policy": "shortest_path",
                         "nodes": sorted([*self.topo.routers, *self.topo.hosts]),
                         "links": links, "flows": flows},
        }

    def _route_is_in_topology(self, route: tuple[str, ...]) -> bool:
        edges = set()
        for a, _ia, b, _ib in self.topo.links:
            edges.update(((a, b), (b, a)))
        for host, info in self.topo.hosts.items():
            edges.update(((host, info.router), (info.router, host)))
        return all((src, dst) in edges for src, dst in pairwise(route))

    def _predict(self, payload: dict) -> dict:
        request = Request(self.profile.endpoint.rstrip("/") + "/predict",
                          data=json.dumps(payload).encode(),
                          headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urlopen(request, timeout=self.timeout_seconds) as response:
                if response.status != 200:
                    raise RuntimeError(f"twin service returned HTTP {response.status}")
                return json.loads(response.read())
        except URLError as error:
            raise RuntimeError(str(error)) from error
