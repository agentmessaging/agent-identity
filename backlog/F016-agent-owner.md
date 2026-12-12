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

Rule (Juan Pelaez, 2026-12-12): users and agents never share identities. The agent is always the subject of its own token. The owner is named next to it, never in its place.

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

### Token claims (additive)

```json
{
  "sub": "agent:<registration id>",
  "token_type": "agent",
  "agent_id": "<registration id>",
  "owner": { "type": "person", "id": "<user id at this tenant>" }
}
```

- `owner` is REQUIRED on every agent token once a server implements this item. For a tenant-owned agent it is `{ "type": "tenant", "id": "<tenant id>" }`.
- `owner.id` for a person is the tenant-local user id (the same value as `sub` in that person's own user tokens at this tenant). It is never an email or a name.
- A resource server that needs "the person this agent acts for" reads `owner` where `owner.type == "person"`. It MUST NOT treat the agent token as a user token.

### Introspection (adds to "Required Introspection Fields")

| Field | Type | Required | Description |
|---|---|---|---|
| `owner_type` | string | MUST | `person` or `tenant` |
| `owner_id` | string | MUST | As in the token |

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
  - claims and introspection fields;
  - owner list and revoke;
  - a tenant setting for the scopes offered to personal agents (Poppy's `poppy_offered_scopes` already exists on the tenant and can serve).
  - Effort: M, about 4–6 days.
- **Poppy:** the Poppy profile maps its user consent onto `owner.type = person`. Poppy's per-company opaque user id (if it stays distinct from the tenant-local user id) is the value of `owner.id` for Poppy clients. To be settled in the Poppy draft.

### Open questions

1. **Claim shape.** `owner` (proposed) vs the RFC 8693 `act` claim. In `act` and in `draft-oauth-ai-agents-on-behalf-of-user`, `sub` is the USER and `act` names the agent. That conflicts with "users and agents never share identities", where the agent is always `sub`. Proposal: keep `sub` = agent, use `owner`, and note the mapping for interop.
2. **Transfer.** Can ownership move (person to tenant when the person leaves, or person to person)? Proposal: no transfer in v1; re-register.
3. **Scope drift.** When the person loses a granted scope, the agent loses it at the next token. When the person gains one, the agent does not gain it until the person grants it again. Proposal: yes, as stated.
4. **Several tenants.** One AID key may register at many tenants; each registration has its own owner. Proposal: owner is per registration, never global.
5. **F004 interaction.** A sub-agent of a person-owned agent inherits the same owner, and its scopes are a subset. To be specified with F004.
