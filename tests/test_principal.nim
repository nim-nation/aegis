import std/[syncio, assertions]
import aegis

{.feature: "assumeSync".}

var checks = 0
proc check(cond: bool; what: string) =
  inc checks
  if not cond:
    raiseAssert("FAIL: " & what)

let p = newPrincipal("usr_1")
check(p.isAuthenticated, "principal authenticated")
check(p.kind == pkUser, "default kind")
check(p.scope == globalScope, "global scope")
check(p.roles.len == 0, "no roles by default")
check(not p.hasRole("admin"), "no role")

let admin = p.withRoles(@["admin", "editor"]).withAttr("mfa", "totp")
check(admin.hasRole("admin"), "role present")
check(admin.hasAnyRole(@["ops", "editor"]), "any role")
check(admin.attr("mfa") == "totp", "attr")
check(admin.attr("missing") == "", "missing attr")
check(not newPrincipal("").isAuthenticated, "empty principal")

echo "ok: " & $checks & " checks"