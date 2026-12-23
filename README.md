# AI Network-Change Assistant

**An LLM can propose a network change. It only goes live after a model of the network shows it does what was asked and breaks nothing else.**

![Python 3.11+](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![Batfish](https://img.shields.io/badge/Verified_with-Batfish-5B3FD6)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

![One change is applied, one is rejected with the exact traffic that breaks policy, and one is rolled back after a live check fails](docs/media/demo.gif)

*A real run on a 12-node test network. One change is applied. One would let guest Wi-Fi reach a server, so it's rejected. One passes the model but fails the live check, so it's rolled back.*

## Results

I ran 61 labelled requests through the checks on a live test network, 28 of them designed to break policy.

| | **Full pipeline** | Live tests + rollback only | No checks |
|---|---|---|---|
| Bad changes stopped before reaching the network | **28 of 28** | 0 of 28 | 0 of 28 |
| Bad changes still live at the end | **0** | 9 | 28 |
| Valid requests handled correctly | **29 of 29** | 29 of 29 | 29 of 29 |
| Time to reject a bad change (median) | **2.4 s** | – | – |

> **What this does and doesn't show:** these results test the *checks*, not the LLM. A fixed compiler wrote the configs, so every bad change came from the request itself. The LLM path is built, but measuring it is the next step.

**What I learned:** testing live and rolling back isn't enough. It missed 9 of the 28 bad changes, for example an opened port that no service was listening on yet. The model checks every possible packet, so it caught them all.

[Full results, each checking layer and the findings →](EVALUATION.md)

## Key features

- **Plain language in, typed intent out.** Claude turns the request into a strict schema, and asks a question or refuses when it's vague or unsupported.
- **Checked before deployment.** Batfish tests the change against 14 network rules, then confirms that no other traffic is affected.
- **Rejections you can act on.** A failed check returns the exact traffic that broke the rule, which also goes back to the LLM for another try.
- **Automatic rollback.** Live tests run after each change. If one fails, the old config comes back and is checked again.
- **Audit log.** Each run records the request, every attempt, the checks and the timings.

## How it works

```mermaid
flowchart LR
    R[Plain-language<br/>request] --> I[Typed intent<br/>LLM]
    I --> C[Config<br/>LLM]
    C --> V{Safe in the<br/>network model?}
    V -->|no, with the reason| C
    V -->|yes| D[Apply + live tests]
    D -->|pass| OK[Applied]
    D -->|fail| RB[Rolled back]
```

## Tech stack

**LLM:** Claude with structured outputs, Pydantic · **Verification:** Batfish, custom iptables linter · **Network lab:** Containerlab, FRRouting (OSPF), Docker · **Viewer:** Streamlit · **Tests:** pytest

## Setup

**See the results in a browser** (Python only, no Docker or API key):

```bash
git clone https://github.com/fauzan111/AI-network-change-assistant-with-pre-deployment-verification.git
cd AI-network-change-assistant-with-pre-deployment-verification
python -m venv .venv-ui && source .venv-ui/bin/activate   # Windows: .venv-ui\Scripts\activate
pip install -r requirements.txt
streamlit run streamlit_app.py
```

**Run the real network lab.** You need Docker and [uv](https://docs.astral.sh/uv/):

```bash
make setup images batfish   # environment, lab images, Batfish
make lab-up                 # start the 12-node network
make test                   # 54 tests; the 6 that need Batfish skip if it isn't running
make eval-template          # rerun the results above, no LLM needed
```

**Try a request with Claude** (needs `ANTHROPIC_API_KEY`, costs API credits):

```bash
.venv/bin/netchange request "allow https from the branch office to web1"
```

## Limits

- The LLM path hasn't been benchmarked yet.
- One test network with 6 routers and 6 hosts.
- Only three kinds of change are supported: allow a service, block a service, or change a route's cost.
- Batfish misreads some firewall rules, so the linter only allows the ones it models exactly.

## Roadmap

- [x] Verification pipeline, live lab, rollback, 61-request evaluation, results viewer
- [ ] Benchmark Claude writing the configs, adding one checking layer at a time
- [ ] Test hostile and ambiguous requests (already labelled in the dataset)
- [ ] Support stateful firewall rules

## License

[MIT](LICENSE)
