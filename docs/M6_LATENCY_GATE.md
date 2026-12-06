# M6 Project 4 latency gate (pilot contract)

## Decision contract

The gate runs after Batfish reachability and intent checks in `Pipeline.check`, before a candidate
can reach approval or apply. Configure `PipelineConfig(latency_required=True)` and a
`TwinLatencyChecker`; a missing checker fails closed. The gate returns one of:

- **passed**: every profile flow has exactly one accepted candidate route, a valid RouteNet-Fermi
  prediction in native units, and a converted point prediction at or below its budget;
- **breached**: at least one supported prediction exceeds its flow budget;
- **inconclusive**: route is missing or ambiguous, the service/model is unavailable, the response
  is malformed, or a prediction is unsupported. This blocks approval and apply.

The audit evidence records candidate snapshot, profile, route, offered demand, predicted delay,
budget, units and status. Delay conversion is `native_delay * 0.1 seconds/native * 1000 ms/second`.
The boundary is one-way packet delay along the model's source-host-to-destination-host path,
including modeled LAN and router links. The current gate checks candidate delay against a budget;
it does not claim a causal delta against the baseline or predict round-trip application latency.

## Frozen illustrative profile

`network/latency-pilot.yml` contains five Project 4 business flows, expected offered demand of
4 kbit/s per flow, 1,040-bit packets, 200 kbit/s modeled directed links, 31,200-bit FIFO buffers,
and a 30 ms per-flow demonstration budget. All five flows together are 10% of modeled capacity on
a shared link. Rates and budgets are pilot assumptions, not inferred from firewall intents or
measured link traffic. Paths come from candidate Batfish forwarding traces; ECMP is inconclusive.
The companion `network/latency-pilot-breach.yml` uses 20 ms budgets to demonstrate a predicted
breach on the same candidate. Both thresholds are illustrative choices.

These assumptions are **illustrative and unvalidated for Project 4**. M5's unit mapping and queue
buffer were measured on a separate shaped two-node bottleneck, not this six-router veth lab.
M5's near-load model gap was about 21.36 ms, and lower-load results also included underprediction.
Therefore a passing point estimate is a demo result, not a safety bound or operational SLA. Run
Project 4 lab calibration and quantify uncertainty before treating this gate as an operational
change-control signal.

## Local, no-paid-API demonstration

Start the local twin service with the frozen GNN checkpoint and dataset. In Project 4, run the
structured OSPF fixture through the deterministic template compiler and this required profile:

```sh
.venv/bin/python -m netchange.cli request "M6 OSPF latency demo" \
  --reference-intent network/intents/m6-reroute-demo.json \
  --latency-profile network/latency-pilot.yml --dry-run
```

The only twin integration call is to the local `/predict` endpoint. `--dry-run` prevents lab
application. Start the service with `checkpoints/m3-full.pt`; the endpoint reports the checkpoint
SHA-256 and the gate rejects any other artifact. No external API key is used.

## Dry-run evidence

The Batfish-backed run of the deterministic OSPF fixture passed all five business flows with the
30 ms profile. The four flows crossing the core predicted about 21.99 ms; the local web-to-db
flow predicted about 10.76 ms. With the 20 ms companion profile, four flows breached and the
candidate was rejected before approval. Pointing the profile at an unavailable local port yielded
an inconclusive result, also rejected before approval. Project 4's verification suite passed 54
tests with Batfish running. These were dry runs only; no candidate config was applied. The audit
records are in `runs/audit.jsonl`.
