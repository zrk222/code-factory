# Spec: Module dependencies and Ubuntu CI throughput
Status: implementation requested

## MUST - Functional core
### Description
Reduce unnecessary licensing imports and improve distribution of Ubuntu tests across four Ubuntu Python 3.11 primary CI shards.

### User roles
- Repository maintainer

### Requirements (EARS)
- When `REQ_PARTITION` receives a configured shard and collection, the system shall assign every collected node to exactly 1 shard.
- When `REQ_COMPATIBILITY` receives an existing identity alias or an unconfigured shard seed, the system shall return the existing result.
- When `REQ_REPLAY` evaluates the candidate partition on either independent timing control, the system shall preserve the case count and lower the largest aggregate shard cost.

### Acceptance criteria (Gherkin)
```gherkin
Scenario: Unique shard membership
 Given REQ_PARTITION receives a configured shard and collection
 When REQ_PARTITION assigns each test across the complete shard set
 Then REQ_PARTITION assigns every collected node to exactly 1 shard
Scenario: Existing protocol and shard result
 Given REQ_COMPATIBILITY receives an existing identity alias or an unconfigured shard seed
 When REQ_COMPATIBILITY resolves the result
 Then REQ_COMPATIBILITY returns the existing result
Scenario: Independent timing control
 Given REQ_REPLAY receives either independent timing control
 When REQ_REPLAY evaluates the candidate partition
 Then REQ_REPLAY preserves the case count and lowers the largest aggregate shard cost
```

## SHOULD - Structural
Use the protocol owner for identity-only imports. Compare the largest strongly connected component against 140 of 273 top-level modules and verify that the identity-only import edges are removed.
