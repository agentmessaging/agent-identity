# AID-WAG Bridge Profile (draft 0.1)

Status: draft for review. This profile pins
draft-carleton-workload-authz-grant-02. The WAG draft can change.
Implementations must put the bridge behind a feature flag.

## 1. Purpose

AID is the root identity layer. An AID agent has an Ed25519 key
pair. A human approves the registration of the agent. The issuer
can suspend the agent. The issuer can delete the agent.

WAG is an export format. A platform signs a short assertion for
one agent. A third party authorization server accepts the
assertion. The third party needs no per-agent provisioning.

The bridge has two directions:

1. Outbound. An AID agent proves possession of its key. The
   platform mints a WAG for a third party.
2. Inbound. A third party agent presents a WAG. The local system
   creates or finds a local agent record. Local policy decides
   admission and permissions.

AID keeps lifecycle control. WAG gives interoperability. Neither
protocol replaces the other.

## 2. Roles

| Role | Duty |
|---|---|
| AID issuer | Registration, approval, status, scope ceiling, signing keys |
| Workload Identity Provider | WAG signing for one tenant |
| Authorization server | WAG acceptance, local policy, access token issuance |
| Agent | Key possession proof in AID, assertion presentation in WAG |
| Sponsor | Human who approves admission at the relying party |

One deployment can hold several roles. Role separation in config
is mandatory. Key separation is mandatory.

## 3. Outbound profile: AID agent to WAG

### 3.1 Issuer identifier

Each tenant has a distinct issuer identifier. The form is:

```text
https://identity.example.com/issuers/<tenant>
```

The metadata issuer value must equal the registered identifier.
Clients must check equality before they trust a key. Shared
issuer mode is not part of this profile.

### 3.2 Minting

The agent requests a WAG for one target authorization server.
The request names the target issuer and the resource. The agent
signs a proof of possession with its Ed25519 key. The proof
covers the target, the resource, a nonce and a timestamp.

The platform checks four facts before it signs:

1. The agent registration is active.
2. The proof signature is valid.
3. The requested scopes fit the role ceiling of the agent.
4. The target is on the allow list of the tenant.

A suspended agent receives no WAG. A deleted agent receives no
WAG. Suspension therefore stops outbound access at minting time.

### 3.3 Assertion claims

| Claim | Value |
|---|---|
| typ | oauth-wag+jwt |
| alg | ES256 |
| iss | Tenant issuer identifier |
| sub | Stable opaque agent identifier |
| aud | Target authorization server issuer |
| exp | iat plus 45 seconds maximum |
| iat | Issue time |
| jti | Unique value per assertion |
| scope | Intersection of role scopes and requested scopes |
| nickname | Display name of the agent |
| tenant | Tenant identifier |
| agent_id | Internal agent identifier |
| platform | Platform name |

The sub value is never reassigned. The sub value is not the AMP
address. The sub value is not the did:key value. A pairwise sub
value per target is a future option. It needs a succession rule
before use.

The nickname claim is display data. It is never an authorization
input. It is never a record key.

### 3.4 Keys

The Workload Identity Provider uses an ES256 key. The key is
separate from AID token signing keys. The JWKS endpoint publishes
the public key. Rotation publishes the new key beside the old
key. The overlap period is 24 hours minimum.

## 4. Inbound profile: WAG to local agent record

### 4.1 Registration of a provider

An administrator registers a Workload Identity Provider one time.
The registration record has the issuer identifier and the JWKS
address. It has a scope map and a permission ceiling. It has a
sponsor for the registration. It has a maximum token lifetime.

Unknown issuers receive a refusal before any network call. Key
material in the assertion is never trusted. Key locations in the
assertion are never trusted.

### 4.2 Validation order

The authorization server checks in this order. It stops at the
first failure.

1. The typ value equals oauth-wag+jwt.
2. The iss value matches one registration exactly.
3. The signature verifies with a configured key.
4. The aud value names this authorization server.
5. The exp and iat values fit the clock skew allowance.
6. The resource value names a local resource.
7. The jti value is new for this issuer.
8. The tenant claim matches the registration, when present.

The clock skew allowance is 30 seconds maximum. The replay store
keeps each jti value for lifetime plus allowance. The store is
durable and shared between instances. A store loss causes
rejection of assertions from before the loss.

### 4.3 Local record and admission

The local record key is issuer plus sub. First assertion creates
the record in a pending state. Local policy moves the record to
an active state. Policy has two modes:

- Auto-admit mode. The registration sponsor covers all agents
  from that provider. The ceiling bounds every agent.
- Grant mode. A sponsor approves each agent. No grant means no
  access.

Auto-admit mode fits a trusted platform tenant. Grant mode fits
external agents. The default mode is grant mode.

The grant record binds the sponsor to the exact ceiling and
expiry. Each audit entry carries a hash of that record. A later
edit makes a new hash. Old entries stay verifiable against the
terms they ran under.

### 4.4 Permissions

Issuer scopes are input. The scope map translates scopes to
local permissions. An unmapped scope grants nothing. The ceiling
can only narrow permissions. The default decision is deny.

The access token lifetime is 15 minutes maximum. No refresh
token is issued. The agent requests a new WAG for a new token.
The access token carries the provider and the agent identifier.
Resource servers can therefore attribute each request.

## 5. Lifecycle mapping

| AID event | Outbound effect | Inbound effect |
|---|---|---|
| Agent suspended | Minting stops | Local record can suspend by policy |
| Agent deleted | Minting stops permanently | Local record retires, sub stays reserved |
| Agent reactivated | Minting resumes after checks | Local record needs sponsor review |
| Role changed | Scope intersection changes at next mint | Ceiling review at next admission |
| Provider key rotated | New kid in JWKS | Key refresh on unknown kid |
| Provider deregistered | Not applicable | All records from issuer refuse |

Retirement is final for a sub value. Reactivation of a local
record needs the same checks as admission. A false reactivation
is more dangerous than a false suspension.

## 6. Delegation

A person can approve an agent in AID. The approval record is
server-side. A WAG for that agent can carry an act claim. The sub
value names the person. The act.sub value names the agent.

Scope intersection runs at each mint. Current scopes of the
person bound the assertion. Loss of a person scope removes the
agent scope at the next mint.

This section is design. Implementation is pending. It depends on
the agent owner design in backlog F016.

## 7. Security considerations

- The assertion is a bearer credential. Lifetime and audience
  bound the damage from theft. Replay rejection adds single use.
- Proof at minting protects issuance. It does not protect use.
  DPoP binding at redemption and use is a future profile.
- The platform signing key is a trust center. Custody needs HSM
  or KMS storage in production. Compromise needs a deregistration
  procedure at each relying party.
- Nickname impersonation is possible. Display surfaces must show
  the provider next to the nickname.
- One sub value at each server enables correlation. Pairwise sub
  values are the mitigation. See WAG issue 41.
- Auto-admit mode creates records at platform speed. A cap on new
  records per registration limits abuse.

## 8. Conformance checklist

An implementation passes this profile when each item has a test:

1. Valid assertion receives a token.
2. Wrong typ receives a refusal.
3. Unknown issuer receives a refusal with no network call.
4. Wrong audience receives a refusal.
5. Expired assertion receives a refusal.
6. Replayed jti receives a refusal.
7. Tenant mismatch receives a refusal.
8. Unmapped scope grants nothing.
9. Ceiling narrows mapped permissions.
10. Suspended AID agent receives no minted WAG.
11. Deleted agent sub value stays reserved.
12. Access token has no refresh token.

## 9. Implementation plan

Phase 1: reference code in this repository. A wag module with
mint and accept functions. Tests for the checklist in section 8.

Phase 2: Crabmail acceptor. Claude Managed Agents users connect
through WAG. Messaging identity stays in AMP and Crabmail.

Phase 3: AI Maestro issuer. Ephemeral subagents receive WAG
assertions for third party tools. Lifecycle stays in AI Maestro.

Phase 4: Operario and The Company Tool. Issuer and acceptor for
enterprise MCP surfaces. Desktop application control stays in
Operario. WAG does not solve that problem.

## 10. Open questions

1. Pairwise sub derivation and succession.
2. DPoP binding profile and discovery.
3. Retirement signal format between platforms.
4. Sponsor claim name and shape.
5. Metadata profile block for provider discovery.

Each question has a live issue in the WAG repository. This
profile updates when editors settle those issues.
