# System Overview: Acme Cloud "HelpDesk AI"

## 1. What it does

HelpDesk AI is a chat assistant embedded in the Acme Cloud customer portal. A signed-in customer can ask it to:

- answer product questions (retrieval from the knowledge base)
- look up their own orders and invoices
- issue refunds up to a policy limit
- open a support ticket for a human agent

Support staff use a separate **admin console** to review conversations and approve larger refunds.

## 2. Architecture

| Layer | Component | Notes |
|---|---|---|
| Edge | Amazon CloudFront + AWS WAF + AWS Shield Standard | Managed rule groups, rate-based rules, Bot Control |
| Identity | Amazon Cognito | Customer sign-in, JWT issuance, optional MFA |
| Network | VPC with public subnets (ALB only) and private subnets (everything else) | VPC endpoints for AWS services; NAT egress allow-listed |
| Application | Agent API on ECS Fargate | Orchestrates the LLM and executes tool calls |
| Model | Amazon Bedrock | Foundation model accessed through a VPC endpoint |
| Tools | Orders service (RDS PostgreSQL), Refund API (internal payments service), Knowledge base (S3 + OpenSearch vector index), Ticketing SaaS (third party, via API + webhooks) | Each tool has its own IAM role or API scope |
| Secrets | AWS Secrets Manager | Automatic rotation for database credentials |
| Logging | CloudTrail, VPC Flow Logs, WAF logs, app audit logs → separate log-archive account (S3 Object Lock) → SIEM | |
| Admin | Admin console behind SSO + MFA, reachable only over corporate VPN/ZTNA | |

## 3. Data flow diagram

```mermaid
flowchart LR
    subgraph Internet["Internet (untrusted)"]
        C[Customer browser<br/>chat widget]
        ATK[Attacker]
    end

    subgraph Edge["TB1: AWS edge"]
        CF[CloudFront + AWS WAF<br/>+ Shield]
        COG[Cognito]
    end

    subgraph VPC["TB2: Acme VPC (private subnets)"]
        ALB[ALB]
        API[Agent API<br/>ECS Fargate]
        ORD[(Orders DB<br/>RDS)]
        REF[Refund API]
        KB[(Knowledge base<br/>S3 + OpenSearch)]
        SM[Secrets Manager]
    end

    subgraph Model["TB3: model provider"]
        LLM[Amazon Bedrock<br/>LLM]
    end

    subgraph SaaS["TB4: third-party SaaS"]
        TIX[Ticketing SaaS]
    end

    subgraph Corp["TB5: corporate network"]
        ADM[Admin console<br/>SSO + MFA]
    end

    subgraph Logs["TB6: log-archive account"]
        LOG[(Audit logs<br/>S3 Object Lock)]
        SIEM[SIEM]
    end

    C -- HTTPS + JWT --> CF
    ATK -. attacks .-> CF
    C -- sign-in --> COG
    CF --> ALB --> API
    API -- prompt + context --> LLM
    LLM -- "tool-call request (UNTRUSTED)" --> API
    API -- customer_id from JWT --> ORD
    API -- refund request --> REF
    API -- retrieval --> KB
    API -- create ticket --> TIX
    TIX -- webhook (HMAC) --> API
    API --> SM
    ADM --> API
    API --> LOG
    CF --> LOG
    LOG --> SIEM
```

## 4. Trust boundaries

| ID | Boundary | Why it matters |
|---|---|---|
| TB1 | Internet → AWS edge | All customer and attacker traffic arrives here |
| TB2 | Edge → private VPC | Only the ALB is internet-facing; everything else is private |
| TB3 | Agent API ↔ LLM provider | Customer data leaves our code; **model output comes back as untrusted input** |
| TB4 | Agent API ↔ third-party SaaS | Outbound data sharing and inbound webhooks |
| TB5 | Corporate network → admin console | Privileged staff access |
| TB6 | Workload accounts → log-archive account | Logs must survive a compromised workload |

## 5. Assets

| Asset | Sensitivity | Why |
|---|---|---|
| Customer PII (name, email, address) | High | Privacy and regulatory exposure |
| Order and invoice history | High | Business-confidential, per-customer |
| Refund capability | High | Direct financial loss |
| Session tokens / JWTs | High | Account takeover |
| Database and API credentials | Critical | Pivot to every data store |
| System prompt and tool definitions | Medium | Shows internal logic; should contain no secrets |
| Knowledge base content | Medium | Integrity matters: customers act on it |
| Audit logs | High | Needed for non-repudiation and incident response |
| LLM usage budget | Medium | Abuse means direct cost |

## 6. Security assumptions

1. AWS-managed services (Cognito, Bedrock, Secrets Manager) work as documented.
2. Bedrock does not use customer prompts to train models, per the AWS service terms.
3. The corporate SSO provider enforces phishing-resistant MFA for staff.
4. The Refund API is owned by the payments team and enforces its own limits independently of the agent.

## 7. Out of scope

- Physical security and AWS's own infrastructure
- Attacks on the foundation model's training process
- The payments processor beyond the internal Refund API
- Customer endpoint compromise (malware on the customer's device)

## 8. Design principles used

- **The LLM is not a security boundary.** Every tool call is authorized and validated as if it came from the internet.
- **Identity comes from the session, never from the model.** Tools take `customer_id` from the verified JWT.
- **Least agency.** The agent gets only the tools it needs; state-changing tools need user confirmation and have server-side caps.
- **Defense in depth at the edge.** WAF, rate limits and bot control sit in front of every request, including the chat endpoint.
- **Logs live somewhere the workload can't reach.**
