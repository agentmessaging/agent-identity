# F016 — Every agent has an owner: a person or the tenant

**Status:** Todo (proposal)
**Type:** Feature
**Created:** 2026-12-12
**Priority:** High
**Category:** Protocol
**Related:** F004 (delegation chains), F015 (identity anchor), Poppy (Personal Agent Protocol) user consent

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

**Person-owned agent** (RFC 8693 section 4.1, `act`):

```json
{
  "iss": "<tenant issuer>",
  "sub": "<the person's user id at this tenant>",
  "act": { "sub": "agent:<registration id>" },
  "token_type": "agent",
  "agent_id": "<registration id>",
  "scope": "...",
  "jti": "...", "exp": 0, "iat": 0
}
```

**Tenant-owned agent** (it acts for no person, as a client-credentials client does):

```json
{ "sub": "agent:<registration id>", "token_type": "agent", "agent_id": "<registration id>" }
```

- `token_type: "agent"` is REQUIRED on every agent token. `act` is REQUIRED when the owner is a person, and absent otherwise.
- `sub` for a person is the tenant-local user id, the same value as `sub` in that person's own user tokens at this tenant. It is never an email or a name.
- The agent token MUST NOT carry the claims a server uses to treat a token as a signed-in user's session (for 23blocks Auth: `user_unique_id`, `user_role_id`).

### Separation of agent and user tokens (normative)

Same `sub` does not mean same identity. A token with `act` (or `token_type: "agent"`) is an agent token.

1. An auth server MUST NOT issue a user token in exchange for an agent token, and MUST NOT refresh an agent's session into a user session or the reverse. An agent gets each token only with its own proof of possession.
2. A resource server that identifies "the signed-in user" from `sub` MUST first check the token is not an agent token. Endpoints that act on the person's own account MUST refuse agent tokens unless they explicitly allow agents. Examples: password, email, MFA, account deletion, approving or revoking agents, minting keys.
3. An endpoint meant for agents only MUST refuse a user token.
4. Allowing an agent on an endpoint is opt-in per endpoint (a scope the person granted), never implied by `sub`.

### Audit (normative)

- The auth server MUST log every agent token it issues or denies, with the agent, the person (`sub`, when person-owned), the scopes, and the reason for a denial.
- A resource server SHOULD log `act.sub` next to `sub` for every request made with an agent token, so an action reads as "agent X, for person Y". It MUST NOT log the action as the person's alone.
- A person can see the actions taken by their own agents. An administrator can see all of them.

Delegation chains (F004) nest `act` as RFC 8693 describes: the outermost `act` is the current actor.

### Introspection (adds to "Required Introspection Fields")

| Field | Type | Required | Description |
|---|---|---|---|
| `owner_type` | string | MUST | `person` or `tenant` |
| `act` | object | MUST when person-owned | As in the token (RFC 8693 section 4.1; introspection returns it too) |

`active` is `false` with `reason: owner_inactive` when a person owner is not active.

### Owner management

- A person lists their own agents: `GET /agent_registrations?owner=me` (person token, no admin scope).
- A person revokes their own agent: `POST /agent_registrations/:id/suspend` or `DELETE /agent_registrations/:id` with their own token, allowed when they are the owner.
- Administrators keep full control over every agent in the tenant, of either type.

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
  - claims and introspection fields (`sub` = person, `act`, no `user_unique_id`/`user_role_id` in agent tokens);
  - refusing agent tokens on account endpoints (`current_user` is nil for an agent token; owner checks also require "not an agent token");
  - audit of every agent token issued or denied, with the person;
  - owner list and revoke;
  - a tenant setting for the scopes offered to personal agents (Poppy's `poppy_offered_scopes` already exists on the tenant and can serve).
  - Effort: M, about 4–6 days.
- **Poppy:** the Poppy profile maps its user consent onto a person-owned agent: `sub` = the person, `act.sub` = the agent. If Poppy's per-company opaque user id stays distinct from the tenant-local user id, it is the `sub` for Poppy clients. To be settled in the Poppy draft.

### Open questions

1. **Claim shape: decided** (Juan, 2026-12-12). Follow RFC 8693: `sub` is the person and `act.sub` is the agent; separation is enforced by token type, not by leaving the person out.
2. **Transfer.** Can ownership move (person to tenant when the person leaves, or person to person)? Proposal: no transfer in v1; re-register.
3. **Scope drift.** When the person loses a granted scope, the agent loses it at the next token. When the person gains one, the agent does not gain it until the person grants it again. Proposal: yes, as stated.
4. **Several tenants.** One AID key may register at many tenants; each registration has its own owner. Proposal: owner is per registration, never global.
5. **F004 interaction.** A sub-agent of a person-owned agent inherits the same owner, and its scopes are a subset. To be specified with F004.
