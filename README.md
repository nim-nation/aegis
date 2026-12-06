# aegis

Authorization for Nimony: **principals, roles, grants and decisions**.

`aegis` is a leaf. It imports `std` only and knows nothing about
authentication, HTTP, SQL, sessions or tokens. Authentication produces a
`Principal`; `aegis` decides what that principal may do.

## Roles and permissions

```nim
import std/assertions
import aegis

let acl = newAcl()
acl.defineRole("user", permissions = @["posts.read"])
acl.defineRole("editor", permissions = @["posts.update"],
               inherits = @["user"])
acl.defineRole("admin", permissions = @["users.manage"],
               inherits = @["editor"])

acl.assign("usr_ada", "editor")

discard acl.seal()   # validates parents, cycles and grants

let p = newPrincipal("usr_ada").withRoles(acl.rolesFor("usr_ada"))
assert acl.can(p, "posts.update")
assert acl.can(p, "posts.read")      # inherited
assert not acl.can(p, "posts.delete")
```

`rolesFor` returns the effective closure: the roles granted to the subject
plus every role they inherit. `permissionsFor` does the same for permissions.

## Scope

Every grant has a `scope`. Empty means global; a non-empty value such as
`"org:123"` only applies when that scope is selected:

```nim
acl.assign("usr_ada", "billing", scope = "org:123")
assert acl.canFor(p, "invoices.read", "org:123")
assert not acl.canFor(p, "invoices.read", "org:456")
```

Multi-tenant enforcement is a later phase. The field exists from day one so
that phase does not migrate data.

## Decisions

`Decision` has three values: `allow`, `deny` and `abstain`. Abstain is not
allow; an unresolved chain fails closed through `finalized`.

```nim
let d = combine(abstain("no policy"), deny("not_owner"))
assert d.isDeny
assert not abstain("no policy").permits
assert abstain("no policy").finalized.isDeny
```

## Roadmap

[`docs/roadmap.md`](docs/roadmap.md) describes permissions from storage,
resource-level ABAC, query scoping and the Gates/Policies registry. The
current core is phase A; each later phase is usable on its own.

## What aegis does not do

- No passwords, login, sessions or JWTs. That is `oath`.
- No HTTP status codes or middleware. That is `breeze/auth`.
- No SQL or persistence. `GrantSource` is the port; the adapter is in
  `breeze/auth_store`.
- No policy language. Gates/Policies build on `Decision` later.