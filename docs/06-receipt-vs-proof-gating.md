# 06. Receipt Integrity vs. Security Proof Gating

## Rule
A verified Knolo receipt (`knolo receipt verify` returning `ok: true` and `knolo receipt cite` returning `knolo-verified-answer-v1`) proves **retrieval integrity**: the cited chunks came unmodified from the pinned V5 Knowledge Image (`byteSha256` + `stateRoot`) under the recorded policy.

A receipt does **not** prove that an application or security policy is free of bypasses.

## Required Verification Pattern for Security Agents
1. **Pin the edition:** Always bind every retrieval to a specific image `byteSha256` and `stateRoot`. Reject cross-edition pin swaps fail-closed.
2. **Check completeness before deciding:** If a retrieval returns only a partial slice of a policy (for example, a fallback `DENY` rule without the upstream middleware/guard rules), an automated gate MUST return **`ABSTAIN` (`INCOMPLETE_POLICY_CONTEXT`)** even when the receipt is cryptographically valid.
3. **Run an independent oracle:** Evaluate concrete benign and adversarial inputs against the full parsed policy specification (canonical path containment, exact URL origin matching, normalized route boundaries, and own-property role lookups) before approving a security change.
