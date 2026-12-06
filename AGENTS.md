# aegis — agent notes

- aegis is authorization. It never knows authentication, HTTP, SQL, sessions,
  JWT or cookies.
- The leaf invariant is real: `src/` imports std only. `ci/check.sh` compiles a
  probe and rejects any dependency outside std.
- Default deny. An unknown role, an unknown permission, an absent principal or
  an open chain that only abstains never allows.
- `Decision` is not a bool. Keep `dkAllow`, `dkDeny` and `dkAbstain` distinct;
  the HTTP adapter is the only place that maps them to 401/403/404.
- `seal` validates the graph (parents exist, no cycles) and that every grant
  names a defined role. Call it after building the ACL.
- Grants carry a `scope` from day one: empty is global, non-empty is a tenant.
  Enforcement of tenant isolation is a later phase; the shape must not change.
- `rolesFor` returns the effective closure (direct + inherited). `can` uses the
  roles already on the principal; `canFor` re-loads them in a scope.
- `GrantSource` (`aegis/grant_source`) is the persistence port for role
  membership. aegis defines it; `breeze/auth_store` implements it. Keep it
  std-only like the rest of the package.
- Keep `Principal` free of credentials. It is a value authentication produces
  and authorization consumes.
- Permissions are opaque strings (`posts.update`). Do not invent a policy
  language here; `Decision` and `combine` are the seam for Gates/Policies.
- Run `NIMONY=... ./ci/check.sh` after any change.