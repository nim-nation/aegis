# aegis — roadmap

`aegis` is the authorization kernel. The current version has principals,
roles, in-memory inheritance, scoped grants and the three-valued `Decision`.
The phases below add storage-backed permissions, resource-level decisions,
query scoping and a policy registry. They are ordered so each phase is usable
without the next one.

## Phase A — current core (done)

- `Principal`, `PrincipalKind`, `globalScope`.
- `RoleDef`, `Grant`, `Acl`, `defineRole`, `assign`, `seal`.
- `seal` rejects unknown parents, cycles, duplicate role definitions and
  grants pointing at undefined roles.
- `rolesFor`, `permissionsFor`, `can`, `canFor`, `decide`.
- `Decision` with `allow`, `deny`, `abstain`, `finalized`, `combine`.
- `GrantSource` port for role membership.

## Phase B — permissions and inheritance from storage

**Goal:** roles and permissions are data, not a hand-written ACL.

### Types

`RoleDef` already has `permissions` and `inherits`. Add a catalog constructor
that keeps `Acl` immutable after sealing:

```nim
type
  RoleCatalog* = object
    roles*: seq[RoleDef]
    grants*: seq[Grant]

proc buildAcl*(c: RoleCatalog): Result[Acl, AclError]
```

`buildAcl`:

1. Defines every role.
2. Assigns every grant.
3. Calls `seal` and returns the error if the graph is invalid.
4. Returns the sealed `Acl`.

### Permission matching

- Permission names are `resource.action` (`posts.update`, `users.manage`).
- Matching is exact in this phase. Do not add wildcard matching without a
  written rule: `posts.*` changes the meaning of every stored permission.
- An unknown permission is a deny; it is not an error.
- Add `permissionsOf(p)` only if a handler needs to render them; do not put
  permissions in every principal by default.

### Persistence contract

The adapter lives outside `aegis` (today `breeze/auth_store`). It needs:

- all roles with their permissions;
- all `role_inherits(role_id, parent_id)` edges;
- all `user_roles(user_id, role_id, scope)` grants.

`aegis` does not know SQL, table names or column names.

### Acceptance

- A permission granted through a parent role allows the child.
- Removing a parent permission denies on the next ACL build.
- A cycle, missing parent or duplicate grant fails at `buildAcl`/`seal`,
  before serving traffic.
- `canFor` with scope selects the right grants.
- 100% default deny: no principal, no role, no permission, no allow.

## Phase C — ABAC, resources and query scoping

**Goal:** decide on a concrete resource and never leak rows in a list.

### Types

```nim
type
  Resource* = object
    kind*: string
    id*: string
    ownerId*: string
    scope*: string
    attrs*: Table[string, string]

  Context* = object
    now*: int64
    method*: string
    ip*: string
    attrs*: Table[string, string]

  Check* = proc (p: Principal; r: Resource; c: Context): Decision {.closure.}
```

### Helpers

- `owner(p, r)`: `r.ownerId == p.publicId`.
- `sameTenant(p, r)`: `p.scope == r.scope` (with an explicit global/admin
  rule; never implicit).
- `attrEq(field, value)`, `inList(field, values)`.
- `allow`, `deny(reason, hideAsNotFound)`, `abstain`.

### Filters

A route check does not protect `findAll`. Add a small filter AST:

```nim
type
  FilterKind* = enum fkAll, fkNone, fkEq, fkIn, fkAnd, fkOr, fkOwner

  Filter* = object
    kind*: FilterKind
    field*: string
    value*: string
    values*: seq[string]
    left*, right*: Filter
```

- `aegis` defines the AST and combinators (`andFilter`, `orFilter`).
- The adapter translates it to the SQL layer (`Cond` in siphon).
- A read policy returns `Filter`; an action policy returns `Decision`.
- `fkAll` is only legal for a global admin decision; default is `fkNone`.

### Acceptance

- List endpoints apply `visibleFilter`; a user cannot see another tenant's
  rows even when they guess an id.
- `count` uses the same filter as `findAll`.
- 404 vs 403: a resource the principal cannot see is 404; one it can see but
  cannot mutate is 403.
- Tests assert generated SQL/params, not only HTTP status.
- No per-row authorization queries in a list (N+1).

## Phase D — Gates/Policies registry

**Goal:** one place to decide, with deterministic composition and audit.

### Types

```nim
type
  Policy* = ref object
    resource*: string
    before*: seq[Check]
    checks*: Table[string, Check]
    after*: seq[Check]

  Registry* = ref object
    gates*: Table[string, Check]
    policies*: Table[string, Policy]
    default*: DecisionKind           # dkDeny

  ResourceResolver* = proc (kind, id: string):
    Result[Resource, string] {.closure.}
```

### Resolution order

1. Global `before` gates.
2. Policy `before`.
3. Action check.
4. `after` observers.
5. `abstain` → `deny`.

First definitive decision wins. `after` cannot change the result. A missing
gate, policy or action abstains and therefore denies.

### Audit

A decision record contains: request id, principal public id, action, resource
kind/id, decision, reason, timestamp. It must not contain tokens, cookies,
passwords, hashes or free-form PII.

### Shadow mode

Evaluate policies and log decisions without enforcing, compare with the
current behavior, then enable enforcement per resource. Do not flip the whole
app at once.

### Acceptance

- Matrix tests: principal × action × resource × context.
- Property test: no policy = deny.
- `before` short-circuits; `after` cannot override.
- Resolver failure = 500/deny, never allow.
- `deny(hideAsNotFound)` produces 404 in the HTTP adapter.
- Every registered action has a check (or an explicit `abstain` policy).

## Phase E — policy engine (only if needed)

- Integrate OPA/Cedar/CEL behind a `PolicyStore`/`Check` provider.
- The engine returns `Decision`; it does not replace the registry or the
  audit trail.
- Do not embed a policy language in `aegis`. It is a different product and a
  different threat model.

## What aegis must never do

- Import HTTP, SQL, JWT, cookies or sessions.
- Store credentials or tokens in `Principal`.
- Allow by default.
- Hide an admin bypass inside an unconditional branch.
- Depend on the client for roles or permissions.
- Treat `abstain` as allow.