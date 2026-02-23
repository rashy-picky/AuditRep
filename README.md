# AuditRep

A Stacks smart contract that establishes on-chain credibility for security auditors through verifiable completion rates, finding accuracy tracking, and multi-signature verification.

---

## Description

AuditRep provides a trustless reputation layer for the security auditing ecosystem. Clients can engage registered auditors, auditors submit structured findings, and an authorized verifier network signs off on completed work. Reputation scores are computed deterministically from four weighted factors—completion rate, finding accuracy, timeliness, and experience—all stored immutably on-chain.

---

## Features

- **Auditor Registration** — Auditors self-register with a display name and build reputation over time.
- **Audit Lifecycle Management** — Full state machine covering pending, in-progress, completed, verified, disputed, and cancelled stages.
- **Findings Tracking** — Auditors submit severity-tagged findings (info through critical) with off-chain detail commitments via hash.
- **Finding Resolution** — Authorized verifiers confirm, dispute, or reject individual findings, directly affecting accuracy scores.
- **Multi-Signature Verification** — Completed audits require a configurable threshold of independent verifier signatures before being marked verified.
- **Weighted Reputation Scoring** — Composite score (0–10000 basis points) derived from completion rate (30%), finding accuracy (40%), timeliness (20%), and experience (10%).
- **Read-Only Preview** — Anyone can preview an auditor's reputation breakdown without triggering a state change.
- **Permissioned Verifier Registry** — Contract owner manages a whitelist of trusted verifiers who resolve findings and sign audits.

---

## Reputation Score Formula

All sub-scores are expressed in basis points (0–10000).

| Component        | Weight | Source                                      |
|------------------|--------|---------------------------------------------|
| Completion Rate  | 30%    | `audits-completed / audits-accepted`        |
| Accuracy Rate    | 40%    | `confirmed-findings / total-findings`       |
| Timeliness Rate  | 20%    | `on-time-completions / total-completions`   |
| Experience Bonus | 10%    | Step function on `audits-completed` count   |

**Experience bonus thresholds:**

| Audits Completed | Bonus  |
|------------------|--------|
| 0                | 0      |
| 1–4              | 2000   |
| 5–9              | 4000   |
| 10–19            | 6000   |
| 20–49            | 8000   |
| 50+              | 10000  |

---

## Contract Functions

### Admin

#### `add-verifier`