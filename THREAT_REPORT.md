# Threat Report: Acme Cloud HelpDesk AI

_Generated from `threats.yaml` (version 1.0, last reviewed 2026-12-16). Do not edit by hand._

## Summary

**18 threats**: 4 High, 13 Medium, 1 Low

| Status | Count |
|---|---|
| open | 3 |
| in-progress | 4 |
| mitigated | 10 |
| accepted | 1 |

## STRIDE coverage

| Category | Threats |
|---|---|
| Spoofing (4) | T06, T07, T15, T16 |
| Tampering (7) | T01, T02, T07, T17, T16, T11, T13 |
| Repudiation (2) | T10, T11 |
| Information Disclosure (4) | T03, T12, T05, T04 |
| Denial of Service (2) | T08, T09 |
| Elevation of Privilege (5) | T01, T18, T05, T14, T15 |

## Risk register (highest risk first)

| ID | Threat | STRIDE | L | I | Score | Rating | Status |
|---|---|---|---|---|---|---|---|
| T03 | Cross-customer data disclosure via order lookup | I | 4 | 5 | 20 | High | mitigated |
| T01 | Direct prompt injection to bypass refund policy | TE | 4 | 4 | 16 | High | mitigated |
| T06 | Account takeover via credential stuffing | S | 4 | 4 | 16 | High | mitigated |
| T18 | Excessive agency in agent tools | E | 3 | 5 | 15 | High | mitigated |
| T02 | Indirect prompt injection through knowledge-base or ticket content | T | 3 | 4 | 12 | Medium | in-progress |
| T07 | XSS through rendered model output in the chat widget | TS | 3 | 4 | 12 | Medium | mitigated |
| T08 | Denial of wallet via token flooding | D | 4 | 3 | 12 | Medium | in-progress |
| T10 | Refunds cannot be attributed to a user or conversation | R | 3 | 4 | 12 | Medium | open |
| T12 | Customer PII sent to and retained by the model provider | I | 3 | 4 | 12 | Medium | in-progress |
| T17 | Compromised third-party dependency | T | 3 | 4 | 12 | Medium | in-progress |
| T05 | Theft of database or API credentials from the workload | IE | 2 | 5 | 10 | Medium | mitigated |
| T14 | Lateral movement from a compromised agent task | E | 2 | 5 | 10 | Medium | mitigated |
| T15 | Unauthorized access to the admin console | SE | 2 | 5 | 10 | Medium | mitigated |
| T09 | Volumetric and application-layer DDoS | D | 3 | 3 | 9 | Medium | mitigated |
| T16 | Spoofed webhook from the ticketing SaaS | ST | 3 | 3 | 9 | Medium | open |
| T04 | System prompt leakage | I | 4 | 2 | 8 | Medium | accepted |
| T11 | Logs disabled or altered after a compromise | RT | 2 | 4 | 8 | Medium | mitigated |
| T13 | Knowledge-base poisoning causes wrong answers to customers | T | 2 | 3 | 6 | Low | open |

## Open action items

- [ ] **T02**: Scan ingested documents for injection patterns before indexing
- [ ] **T08**: AWS Budgets alarm and automatic throttling at 80% of the monthly budget
- [ ] **T10**: Structured audit event per tool call: user ID, session ID, conversation ID, tool, arguments, result
- [ ] **T10**: Audit events shipped to the log-archive account with S3 Object Lock
- [ ] **T12**: PII redaction step before prompts are sent
- [ ] **T17**: SBOM generated and stored for every release
- [ ] **T16**: Verify HMAC signature and timestamp on every webhook
- [ ] **T16**: Restrict the webhook path to the vendor's published IP ranges in WAF
- [ ] **T13**: Article versioning with owner sign-off and periodic review

## Threat details

### T03: Cross-customer data disclosure via order lookup

- **STRIDE:** Information Disclosure
- **Component:** Agent API -> Orders DB  |  **Trust boundary:** TB3
- **Risk:** 4 × 5 = **20 (High)**  |  **Status:** mitigated
- **References:** OWASP-LLM02, OWASP-LLM06

An attacker asks the agent to "look up order 10423". If the tool trusts the customer or order ID chosen by the model, it returns another customer's data (an IDOR through the agent).

**Mitigations**

- [x] Orders tool takes customer_id from the verified Cognito JWT, never from model arguments
- [x] Database queries always filter on the session's customer_id (row-level security in PostgreSQL)

### T01: Direct prompt injection to bypass refund policy

- **STRIDE:** Tampering, Elevation of Privilege
- **Component:** Agent API -> Refund API  |  **Trust boundary:** TB3
- **Risk:** 4 × 4 = **16 (High)**  |  **Status:** mitigated
- **References:** OWASP-LLM01, OWASP-LLM06

A customer tells the agent to ignore its instructions and issue a refund above the policy limit, or for an order that isn't eligible.

**Mitigations**

- [x] Refund API enforces amount cap and eligibility server-side, independent of the agent
- [x] Refunds above $100 are queued for human approval in the admin console
- [x] Tool-call arguments validated against a strict JSON schema

### T06: Account takeover via credential stuffing

- **STRIDE:** Spoofing
- **Component:** Cognito sign-in  |  **Trust boundary:** TB1
- **Risk:** 4 × 4 = **16 (High)**  |  **Status:** mitigated
- **References:** ATTACK-T1110

Automated login attempts with breached credentials take over customer accounts. The attacker then uses the agent to view orders or request refunds.

**Mitigations**

- [x] AWS WAF rate-based rule and Bot Control on the sign-in path
- [x] Cognito advanced security: compromised-credential detection and adaptive auth
- [x] MFA required before refunds are allowed

### T18: Excessive agency in agent tools

- **STRIDE:** Elevation of Privilege
- **Component:** Agent tool set  |  **Trust boundary:** TB3
- **Risk:** 3 × 5 = **15 (High)**  |  **Status:** mitigated
- **References:** OWASP-LLM06

The agent has more tools and permissions than it needs (for example, closing accounts or changing email addresses). A single bad tool call can cause serious harm.

**Mitigations**

- [x] Removed close-account and change-email tools; those flows stay in the portal
- [x] State-changing tools need an explicit confirmation click from the user
- [x] Each tool runs with its own narrowly scoped credentials

### T02: Indirect prompt injection through knowledge-base or ticket content

- **STRIDE:** Tampering
- **Component:** Knowledge base / Ticketing SaaS  |  **Trust boundary:** TB4
- **Risk:** 3 × 4 = **12 (Medium)**  |  **Status:** in-progress
- **References:** OWASP-LLM01, OWASP-LLM08

Hidden instructions are planted in a KB article or ticket comment. They are retrieved into the model's context and steer the agent into unintended tool calls.

**Mitigations**

- [x] Only authenticated staff can write to the KB; changes are peer-reviewed
- [x] Retrieved content wrapped and labelled as data, not instructions
- [ ] Scan ingested documents for injection patterns before indexing

### T07: XSS through rendered model output in the chat widget

- **STRIDE:** Tampering, Spoofing
- **Component:** Chat widget  |  **Trust boundary:** TB1
- **Risk:** 3 × 4 = **12 (Medium)**  |  **Status:** mitigated
- **References:** OWASP-LLM05

The model is induced to emit HTML or JavaScript (or a markdown image that leaks data through its URL). The widget renders it, and it runs in the customer's session.

**Mitigations**

- [x] Model output rendered as escaped text; markdown sanitized, external images blocked
- [x] Strict Content-Security-Policy; session cookies are HttpOnly and SameSite

### T08: Denial of wallet via token flooding

- **STRIDE:** Denial of Service
- **Component:** Agent API -> LLM  |  **Trust boundary:** TB3
- **Risk:** 4 × 3 = **12 (Medium)**  |  **Status:** in-progress
- **References:** OWASP-LLM10, ATTACK-T1499

Bots or abusive users send long or looping requests that drive up model spend and exhaust the service quota.

**Mitigations**

- [x] Per-user and per-IP rate limits (WAF rate-based rules)
- [x] Max input/output tokens and max tool-call iterations per turn
- [ ] AWS Budgets alarm and automatic throttling at 80% of the monthly budget

### T10: Refunds cannot be attributed to a user or conversation

- **STRIDE:** Repudiation
- **Component:** Agent API audit logging  |  **Trust boundary:** TB6
- **Risk:** 3 × 4 = **12 (Medium)**  |  **Status:** open

A customer disputes a refund, or a fraudulent refund is found, and there's no record linking the action to a user, a session and the prompt that triggered it.

**Mitigations**

- [ ] Structured audit event per tool call: user ID, session ID, conversation ID, tool, arguments, result
- [ ] Audit events shipped to the log-archive account with S3 Object Lock

### T12: Customer PII sent to and retained by the model provider

- **STRIDE:** Information Disclosure
- **Component:** Agent API -> LLM  |  **Trust boundary:** TB3
- **Risk:** 3 × 4 = **12 (Medium)**  |  **Status:** in-progress
- **References:** OWASP-LLM02

Prompts carry PII or payment details to the model provider, which creates privacy and compliance exposure.

**Mitigations**

- [x] Bedrock accessed over a VPC endpoint; provider terms exclude training on prompts
- [x] Payment card data never passed to the agent (tokenized in the payments system)
- [ ] PII redaction step before prompts are sent

### T17: Compromised third-party dependency

- **STRIDE:** Tampering
- **Component:** Agent API build pipeline  |  **Trust boundary:** TB2
- **Risk:** 3 × 4 = **12 (Medium)**  |  **Status:** in-progress
- **References:** OWASP-LLM03

A malicious or hijacked Python package (an agent framework, a tokenizer) runs code inside the agent with all of its permissions.

**Mitigations**

- [x] Dependencies pinned with hashes; Dependabot and SCA scanning in CI
- [ ] SBOM generated and stored for every release

### T05: Theft of database or API credentials from the workload

- **STRIDE:** Information Disclosure, Elevation of Privilege
- **Component:** Agent API (ECS Fargate)  |  **Trust boundary:** TB2
- **Risk:** 2 × 5 = **10 (Medium)**  |  **Status:** mitigated
- **References:** ATTACK-T1552

Credentials stored in environment variables, images or code are exposed through a bug, a debug endpoint or a leaked container image.

**Mitigations**

- [x] Credentials kept in Secrets Manager with automatic rotation
- [x] ECS task IAM roles instead of long-lived access keys
- [x] Secret scanning in CI and the container registry

### T14: Lateral movement from a compromised agent task

- **STRIDE:** Elevation of Privilege
- **Component:** VPC / ECS / IAM  |  **Trust boundary:** TB2
- **Risk:** 2 × 5 = **10 (Medium)**  |  **Status:** mitigated
- **References:** ATTACK-T1078

After code execution in the agent container, the attacker pivots to the database, the payments network or other AWS resources.

**Mitigations**

- [x] Private subnets; security groups allow only the required ports between tiers
- [x] Least-privilege task role scoped to specific secrets and resources
- [x] Egress allow-list on the NAT; GuardDuty Runtime Monitoring on ECS

### T15: Unauthorized access to the admin console

- **STRIDE:** Spoofing, Elevation of Privilege
- **Component:** Admin console  |  **Trust boundary:** TB5
- **Risk:** 2 × 5 = **10 (Medium)**  |  **Status:** mitigated
- **References:** ATTACK-T1078

An attacker uses phished staff credentials to approve refunds or read conversations.

**Mitigations**

- [x] SSO with phishing-resistant MFA (FIDO2)
- [x] Console reachable only through corporate VPN/ZTNA
- [x] Two-person approval for refunds above $1,000

### T09: Volumetric and application-layer DDoS

- **STRIDE:** Denial of Service
- **Component:** CloudFront / ALB  |  **Trust boundary:** TB1
- **Risk:** 3 × 3 = **9 (Medium)**  |  **Status:** mitigated
- **References:** ATTACK-T1498

A network-layer or HTTP flood makes the portal and agent unavailable.

**Mitigations**

- [x] CloudFront + Shield Standard absorb L3/L4 floods
- [x] WAF rate-based rules and geo/IP reputation lists for L7
- [x] ALB accepts traffic only from CloudFront (managed prefix list + secret header)

### T16: Spoofed webhook from the ticketing SaaS

- **STRIDE:** Spoofing, Tampering
- **Component:** Webhook endpoint  |  **Trust boundary:** TB4
- **Risk:** 3 × 3 = **9 (Medium)**  |  **Status:** open

An attacker posts fake ticket-update webhooks that inject content into conversations or trigger workflows.

**Mitigations**

- [ ] Verify HMAC signature and timestamp on every webhook
- [ ] Restrict the webhook path to the vendor's published IP ranges in WAF

### T04: System prompt leakage

- **STRIDE:** Information Disclosure
- **Component:** LLM  |  **Trust boundary:** TB3
- **Risk:** 4 × 2 = **8 (Medium)**  |  **Status:** accepted
- **References:** OWASP-LLM07

An attacker extracts the system prompt and tool definitions, learning internal logic and tool names that help them plan further attacks.

**Mitigations**

- [x] No secrets, credentials or internal URLs in the system prompt
- [x] Security controls never rely on the prompt staying secret

### T11: Logs disabled or altered after a compromise

- **STRIDE:** Repudiation, Tampering
- **Component:** CloudTrail / log pipeline  |  **Trust boundary:** TB6
- **Risk:** 2 × 4 = **8 (Medium)**  |  **Status:** mitigated
- **References:** ATTACK-T1562.008

An attacker with a compromised role stops CloudTrail or deletes logs to hide their activity.

**Mitigations**

- [x] Organization trail plus an SCP that denies cloudtrail:StopLogging and DeleteTrail
- [x] Logs written to a separate log-archive account with Object Lock
- [x] SIEM alert on any logging-configuration change

### T13: Knowledge-base poisoning causes wrong answers to customers

- **STRIDE:** Tampering
- **Component:** Knowledge base  |  **Trust boundary:** TB2
- **Risk:** 2 × 3 = **6 (Low)**  |  **Status:** open
- **References:** OWASP-LLM04, OWASP-LLM09

Incorrect or malicious content in the KB leads the agent to give customers wrong security or billing guidance.

**Mitigations**

- [ ] Article versioning with owner sign-off and periodic review
- [x] Agent cites the source article in every answer

---
Reference keys: `OWASP-LLMxx` = OWASP Top 10 for LLM Applications (2025); `ATTACK-Txxxx` = MITRE ATT&CK technique.
