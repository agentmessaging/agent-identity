# F016 — Every agent has an owner: a person or the tenant

**Status:** Accepted (design); implementation pending
**Type:** Feature
**Created:** 2026-12-12
**Priority:** High
**Category:** Protocol
**Related:** F004 (delegation chains), F014 (DPoP), F015 (identity anchor), AMP section 13 (people), Poppy (Personal Agent Protocol) user consent
**Reviewed:** AI Maestro (George), 2026-12-12; points 1–9 are taken in below.

## Description

Today an AID registration has one kind of approval and one source of authority: a tenant administrator approves the agent and gives it a role, and the agent's token names only the agent. The protocol has no idea whose authority the agent exercises.

This item gives every registration an **owner**, of one of two types:

| Owner type | Who approves | Where the agent's scopes come from | Ends when |
|---|---|---|---|
| `person` | The person themself, signed in with their own account at the tenant | The scopes the person granted at approval, never more than the person's own scopes, re-checked at every token issue | The person revokes it, or the person is deleted, suspended or blocked, or loses a granted scope (that scope only) |
| `tenant` | A tenant administrator (today's flow) | The role the administrator assigned | An administrator suspends or deletes it |

Rules (Juan Pelaez, 2026-12-12):
- **Follow the standard for the identity.** A person-owned agent's token uses the RFC 8693 actor model: `sub` is the person the agent acts for, and `act` names the agent (as in `draft-oauth-ai-agents-on-behalf-of-user`).
- **Users and agents never share identities.** This does not mean the person is absent from the agent's token. It means an agent can never use a token minted for the person, and a person's token can never be used as the agent's. Every token says which kind it is, and every server checks.
- **We must see and log what agents do.** Every action taken with an agent token is recorded as the agent's action on behalf of the person.

### Registration

Unchanged for the agent. `POST /agent_registrations/request` returns `authorization_url` and `user_code` as today. The owner is set at approval, by who approves:

- **Person approval.** Any signed-in user of the tenant may open the `authorization_url`. The approval page shows the agent (name, address, fingerprint) and the scopes it asks for. The person picks the scopes to grant from those the tenant offers to personal agents AND the person holds. Approving binds `owner = {type: person, id: <the person's user id at this tenant>}`.
  - New request field, OPTIONAL: `requested_scopes` (space-separated) on `/agent_registrations/request`, so the approval page can show what the agent wants.
  - New server endpoint (RECOMMENDED shape): `POST /agent_registrations/:id/approve` with the person's own access token and `{ "scopes": [...] }`. No `role_id`.
- **Tenant approval.** Unchanged: an administrator approves with `role_id`. Binds `owner = {type: tenant, id: <tenant id>}`.

Existing registrations become `tenant`-owned. Nothing about them changes.

### Scope resolution (amends "Scope Resolution")

For a `person`-owned agent, at every token request:

1. `granted_scopes` = scopes the person granted at approval
2. `owner_scopes` = the person's current scopes at the tenant
3. `registered_scopes` = `granted_scopes ∩ owner_scopes`
4. Then the existing steps (intersection with `scope`, `invalid_scope` on excess)

If the owner is not active (deleted, suspended, blocked), the server MUST refuse the token: HTTP 403, `error: access_denied`, `error_description` naming `owner_inactive`. If `registered_scopes` is empty, `invalid_grant`, as today for an agent whose role has no permissions.

For a `tenant`-owned agent, the rule is the existing one (the role's permissions).

### Token claims

AID uses the RFC 8693 `act` claim (section 4.1) **without** the RFC 8693 token exchange (section 2). The agent never presents a person's token: it gets its own token with its own proof of possession, through the `urn:aid:agent-identity` grant. The person's approval is stored by the auth server and acts as a **server-side `may_act`** (RFC 8693 section 4.4): it says this agent may act for this person, with these scopes. It is never put in a token the person holds.

Tokens follow RFC 9068 (JWT access tokens). The JWT header has `typ: "at+jwt"`.

**Person-owned agent** (RFC 8693 section 4.1, `act`):

```json
{
  "iss": "<tenant issuer>",
  "sub": "<the person's user id at this tenant>",
  "client_id": "agent:<registration id>",
  "act": { "sub": "agent:<registration id>" },
  "aud": "<resource servers that accept agents>",
  "scope": "...",
  "cnf": { "jkt": "<DPoP key thumbprint, F014>" },
  "jti": "...", "exp": 0, "iat": 0
}
```

**Tenant-owned agent** (it acts for no person, as a client-credentials client does):

```json
{ "sub": "agent:<registration id>", "client_id": "agent:<registration id>", "aud": "...", "scope": "..." }
```

- **The token says its kind** through `client_id`. `client_id` (RFC 9068) is REQUIRED on every agent token and is `agent:<registration id>`; a token whose `client_id` starts with `agent:` is an agent token. `act` is REQUIRED when the owner is a person, and absent otherwise.
- The claim name `token_type` is not used: it collides with the OAuth `token_type` response parameter (`Bearer`, `DPoP`). Servers that already send a `token_type: "agent"` claim (23blocks Auth) MAY keep it for compatibility; resource servers MUST NOT rely on it alone.
- `sub` for a person is the tenant-local user id, the same value as `sub` in that person's own user tokens at this tenant. It is never an email or a name.
- The agent token MUST NOT carry the claims a server uses to treat a token as a signed-in user's session (for 23blocks Auth: `user_unique_id`, `user_role_id`).

### Limits on person-owned agent tokens (normative)

With `sub` = the person, a resource server that ignores `act` would treat the agent as the person. So a person-owned agent token:

1. MUST be audience-restricted (`aud`) to resource servers that have opted in to accept agents. An auth server MUST NOT issue it for an audience that has not opted in.
2. MUST have a short lifetime, set by the server and published in discovery (`agent_token_max_lifetime`, seconds). RECOMMENDED: at most 1 hour. Revocation only takes effect when a token expires, so this bounds the exposure.
3. **Until DPoP (F014) is available** (decided, Juan Pelaez, 2026-12-12: do not wait for F014):
   - the server MUST NOT issue a refresh token for it; the agent proves itself with its own key for every new token;
   - its lifetime MUST be minutes, not hours (RECOMMENDED: at most 15 minutes);
   - `aud` is REQUIRED (point 1);
   - a resource server that cannot check `act` MUST NOT accept it.
4. **When the server supports F014**, the token MUST be sender-constrained with DPoP (`cnf.jkt`), and refresh tokens MAY be issued again.

### Separation of agent and user tokens (normative)

Same `sub` does not mean same identity. A token with `act`, or with a `client_id` that starts with `agent:`, is an agent token.

1. An auth server MUST NOT issue a user token in exchange for an agent token, and MUST NOT refresh an agent's session into a user session or the reverse. An agent gets each token only with its own proof of possession.
2. A resource server that identifies "the signed-in user" from `sub` MUST first check the token is not an agent token. Endpoints that act on the person's own account MUST refuse agent tokens unless they explicitly allow agents. Examples: password, email, MFA, account deletion, approving or revoking agents, minting keys.
3. An endpoint meant for agents only MUST refuse a user token.
4. Allowing an agent on an endpoint is opt-in per endpoint (a scope the person granted), never implied by `sub`.

### Audit (normative)

- The auth server MUST log every agent token it issues or denies, with the agent, the person (`sub`, when person-owned), the scopes, and the reason for a denial.
- A resource server SHOULD log `act.sub` next to `sub` for every request made with an agent token, so an action reads as "agent X, for person Y". It MUST NOT log the action as the person's alone.
- A person can see the actions taken by their own agents. An administrator can see all of them.
- **Privacy.** Audit records are kept for a retention period that the tenant sets and publishes (RECOMMENDED default: 1 year). A denial that is not about a person (unknown agent, bad proof, inactive tenant agent) MUST NOT name a person. A server MAY give each resource server a pairwise `sub` for the same person (OpenID Connect pairwise subject identifiers), so resource servers cannot link a person across them.

Delegation chains (F004) nest `act` as RFC 8693 describes: the outermost `act` is the current actor. A nested `act` is **informational only** (RFC 8693 section 4.1). A resource server MUST NOT derive authority from it: F004 sub-agent authority comes from the auth server's records (the registration and its grant), and from the scopes in the token.

### What ownership is bound to

- Ownership is bound to the **registration and its key**, never to a host. An agent that moves to another host with the same key (as AI Maestro does) keeps its registration, owner and grant.
- A registration is per tenant. Using the same key at another tenant is a new registration there, with its own approval and owner. Nothing carries over.

### Revocation (normative)

The server MUST stop issuing tokens, and MUST revoke the agent's refresh tokens, when:

- the owner revokes or suspends the agent, or an administrator does;
- a person owner becomes inactive (deleted, suspended, blocked) (`owner_inactive`);
- the agent's key is reported compromised. The registration is suspended and the agent registers again with a new key. The old key never works again at that tenant.

Revoking an agent also revokes its F004 sub-agents (cascade). Access tokens already issued stay valid until they expire; the short lifetime above bounds this.

### Introspection (adds to "Required Introspection Fields")

| Field | Type | Required | Description |
|---|---|---|---|
| `owner_type` | string | MUST | `person` or `tenant` |
| `client_id` | string | MUST | `agent:<registration id>` |
| `act` | object | MUST when person-owned | As in the token (RFC 8693 section 4.1; introspection returns it too) |

`active` is `false` with `reason: owner_inactive` when a person owner is not active.

### Owner management

- A person lists their own agents: `GET /agent_registrations?owner=me` (person token, no admin scope).
- A person revokes their own agent: `POST /agent_registrations/:id/suspend` or `DELETE /agent_registrations/:id` with their own token, allowed when they are the owner.
- Administrators keep full control over every agent in the tenant, of either type.
- **Conversion, person to tenant.** When a person leaves, an administrator MAY convert their agent to tenant-owned instead of making it register again, so the audit trail continues under the same registration. The conversion assigns a role, removes the person grant, and is logged with the administrator, the former owner and the time. There is no person-to-person transfer.

### Discovery (adds to the `aid_grant` metadata)

| Field | Required | Description |
|---|---|---|
| `owner_types_supported` | MAY | `["tenant"]` (today's servers) or `["person", "tenant"]` |

A client that needs a person owner SHOULD check this before asking a person to approve.

## Why It's Needed

- A person's own agent (Claude Code with a company's skill, on that person's computer) must act for that person and within that person's access. Today the only way to approve it is as a tenant administrator, which gives it a tenant role. That is wider than the person and survives the person leaving.
- Resource servers cannot tell, from an agent token, whose authority it carries. Audit records name the agent but not the human accountable for it.
- First customer need: The Company Tool (tenant OVUZy6YnBLw96A on 23blocks Auth), 2026-12-11/12. Their product depends on a person approving their own agent. Today it is blocked.

## Business Case

- Unblocks a customer product (The Company Tool's personal agents).
- Removes the pressure to give personal agents administrator-made roles (risk mitigation: least privilege, access ends with the person).
- Positions AID for Poppy: Poppy needs "a human's delegated consent" on top of an agent identity (see agents-web `docs/AID-POPPY-MAPPING.md`). The `person` owner is that consent, expressed in AID terms.

## Implementation Plan

- **Spec (this repo):** README sections "Registration" (person approval), "Scope Resolution", token claims, "Required Introspection Fields", "Agent Lifecycle" (`owner_inactive`), discovery metadata. Effort: S.
- **Client scripts:** `aid-request` accepts `--scope` as `requested_scopes`, and says "open this link signed in as yourself" when the server lists `person`. `aid-status` shows the owner from the registration file. Effort: S.
- **Conformance (F012):** cases for owner claims, owner-inactive denial, and scope intersection with owner scopes. Effort: S.
- **Reference server, 23blocks Auth (blocks-auth-api):**
  - columns `owner_type` and `owner_id` on `agent_registrations` (backfill `tenant`), plus `granted_scopes`;
  - the person-approval path;
  - the scope intersection at token issue;
  - claims and introspection fields (`sub` = person, `act`, `client_id`, `typ: at+jwt`, audience and lifetime limits; no `user_unique_id`/`user_role_id` in agent tokens);
  - refresh-token revocation and sub-agent cascade on revoke, owner inactive and key compromise;
  - refusing agent tokens on account endpoints (`current_user` is nil for an agent token; owner checks also require "not an agent token");
  - audit of every agent token issued or denied, with the person;
  - owner list and revoke;
  - a tenant setting for the scopes offered to personal agents (Poppy's `poppy_offered_scopes` already exists on the tenant and can serve).
  - Effort: M, about 4–6 days.
- **Poppy:** the Poppy profile maps its user consent onto a person-owned agent: `sub` = the person, `act.sub` = the agent. If Poppy's per-company opaque user id stays distinct from the tenant-local user id, it is the `sub` for Poppy clients. To be settled in the Poppy draft.

### AMP people (AMP section 13)

- `owner.id` is the person's tenant-local user id (the same as `sub`). AMP section 13 names people by address (`p-...@tenant`) and per-device `key_id`. When the auth server knows the person's AMP address, it MAY return it as `owner.amp_address` in introspection and in the owner list. It is never put in the token.
- A person owner is the agent's **operator** in the sense of AMP 13.6 for this registration: the person who may approve, revoke and see what the agent did. (Open question 7.)
- Client view (AI Maestro, from George's review): the agent's registry entry lists its AID registrations (issuer, registration id, owner type and id), filled from `aid-status`, links the owner to a Person record, and shows it in the agent profile. AMP needs no change.

### Open questions

1. **Claim shape: decided** (Juan, 2026-12-12). Follow RFC 8693: `sub` is the person and `act.sub` is the agent; separation is enforced by token type, not by leaving the person out.
2. **Transfer.** Proposal: an audited administrator conversion from person to tenant (see Owner management), so audit continuity is kept. No person-to-person transfer in v1.
3. **Scope drift.** When the person loses a granted scope, the agent loses it at the next token. When the person gains one, the agent does not gain it until the person grants it again. Proposal: yes, as stated.
4. **Several tenants.** One AID key may register at many tenants; each registration has its own owner. Proposal: owner is per registration, never global.
5. **F004 interaction.** A sub-agent of a person-owned agent inherits the same owner, and its scopes are a subset. Its authority comes from the auth server's records, never from a nested `act`. To be specified with F004.
6. **F014 first? Decided** (Juan Pelaez, 2026-12-12): no. Person owners ship with the interim limits in "Limits on person-owned agent tokens" (proposed by George, AI Maestro). DPoP (F014) follows as hardening, and then becomes a MUST.
7. **AMP operator.** Is a person owner always the AMP 13.6 operator of the agent, or only for this registration? Proposal (Malachi and George agree): only for the agents the person owns through that registration, never more broadly. One agent can have different owners at different tenants. In AI Maestro this matches `humanManager`, which is per agent.
