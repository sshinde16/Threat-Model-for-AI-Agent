# Threat Model: AI Customer-Support Agent on AWS

Note: This is a ractice model. Initial draft created with AI assistance, then reviewed and extended by me."


A threat model, written as code, for an LLM-powered customer-support agent that can look up orders,
issue refunds and open tickets for a fictional SaaS company, **ABC Cloud**.

The project covers **network and edge security** (CloudFront, AWS WAF, VPC segmentation),
**application and identity security** (Cognito, session handling, IDOR), **logging and detection**,
and the newer risks that come with **AI agents** (prompt injection, excessive agency, data leakage
to model providers).

## Why this system?

AI agents can take actions, not just answer questions. When an agent can call a refund API, a single
prompt-injection bug turns into a financial-loss bug. Classic controls (WAF, least privilege,
segmentation, audit logging) still do most of the work. But the agent adds a new trust boundary:
**the model's output is untrusted input**.

## Method

This model follows the four-question framework:

| Question | Where it's answered |
|---|---|
| 1. What are we working on? | [`docs/system-overview.md`](docs/system-overview.md): architecture, assets, data flows, trust boundaries |
| 2. What can go wrong? | [`threats.yaml`](threats.yaml): 18 threats classified with **STRIDE**, mapped to the **OWASP Top 10 for LLM Applications (2025)** and **MITRE ATT&CK** |
| 3. What are we going to do about it? | Mitigations and their status for each threat in `threats.yaml` |
| 4. Did we do a good job? | [`THREAT_REPORT.md`](THREAT_REPORT.md) (generated) plus a CI check that fails if a **High** risk is left **open** |

**Risk scoring:** `risk = likelihood (1-5) × impact (1-5)`

| Score | Rating |
|---|---|
| 15–25 | High |
| 8–14 | Medium |
| 1–7 | Low |

## Repository layout

```
.
├── README.md
├── threats.yaml              # threat register (source of truth)
├── THREAT_REPORT.md          # generated from threats.yaml; do not edit by hand
├── docs/
│   └── system-overview.md    # architecture, DFD, assets, trust boundaries, assumptions
├── tools/
│   └── generate_report.py    # validates threats.yaml, scores risk, writes the report
├── tests/
│   └── test_generate_report.py
├── requirements.txt
└── .github/workflows/threat-model.yml   # CI: validate + regenerate + gate on open High risks
```

## Usage

```bash
pip install -r requirements.txt

# Validate the register and regenerate the report
python tools/generate_report.py

# Same, but exit with an error if any High risk is still "open" (this is what CI runs)
python tools/generate_report.py --fail-on-open-high

# Run the tests
pytest -q
```

## Key findings (summary)

- **The model must never be the access-control decision.** The top risk (T03, score 20) is the agent
  fetching another customer's orders. It's fixed by having the tool read the customer ID from the
  verified session token rather than from model-supplied arguments.
- **Policy lives in code, not in the prompt.** Refund limits and ownership checks are enforced
  server-side in the refund API, so a successful prompt injection (T01) can't exceed them.
- **Cut the agent's tools to the minimum.** The destructive "close account" tool was removed, and
  state-changing actions need explicit confirmation from the user (T18).
- **Classic controls still carry the load:** WAF rate-based rules and bot control (T06, T08, T09),
  private subnets with security groups (T14), and audit logs that can't be tampered with (T10, T11).

See [`THREAT_REPORT.md`](THREAT_REPORT.md) for the full register.

## Scope note

ABC Cloud and its architecture are fictional. They were designed to be realistic for a mid-size
SaaS company and are used here only to demonstrate the method.
