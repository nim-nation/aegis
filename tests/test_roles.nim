import std/[syncio, assertions, result]
import aegis

{.feature: "assumeSync".}

var checks = 0
proc check(cond: bool; what: string) =
  inc checks
  if not cond:
    raiseAssert("FAIL: " & what)

let acl = newAcl()
discard acl.defineRole("user", permissions = @["posts.read"])
discard acl.defineRole("editor", permissions = @["posts.update"],
                       inherits = @["user"])
discard acl.defineRole("admin", permissions = @["users.manage"],
                       inherits = @["editor"])
discard acl.assign("usr_ada", "editor")
discard acl.assign("usr_ops", "admin")
discard acl.assign("usr_ada", "billing", scope = "org:1")
discard acl.defineRole("billing", permissions = @["invoices.read"])

case acl.seal()
of Ok(_): check(true, "seal ok")
of Err(e): raiseAssert("seal: " & $e.kind & " " & e.detail)

let ada = newPrincipal("usr_ada").withRoles(acl.rolesFor("usr_ada"))
check(ada.hasRole("editor"), "direct role")
check(ada.hasRole("user"), "inherited role")
check(not ada.hasRole("admin"), "unrelated role absent")
check(acl.can(ada, "posts.read"), "inherited permission")
check(acl.can(ada, "posts.update"), "direct permission")
check(not acl.can(ada, "posts.delete"), "unknown permission denied")
check(not acl.can(ada, "users.manage"), "other role denied")
check(not acl.can(newPrincipal(""), "posts.read"), "anonymous denied")

check(acl.canFor(ada, "invoices.read", "org:1"), "scoped permission")
check(not acl.canFor(ada, "invoices.read", "org:2"), "other scope denied")
check(not acl.canFor(ada, "invoices.read", ""), "scoped grant not global")
check(acl.decide(ada, "posts.update").isAllow, "decide allow")
check(acl.decide(ada, "root").isDeny, "decide deny")

let unknownParent = newAcl()
discard unknownParent.defineRole("editor", inherits = @["ghost"])
case unknownParent.seal()
of Ok(_): check(false, "unknown parent must fail")
of Err(e): check(e.kind == aclUnknownParent, "unknown parent reported")

let cyclic = newAcl()
discard cyclic.defineRole("a", inherits = @["b"])
discard cyclic.defineRole("b", inherits = @["a"])
case cyclic.seal()
of Ok(_): check(false, "cycle must fail")
of Err(e): check(e.kind == aclCycle, "cycle reported")

let duplicate = newAcl()
discard duplicate.defineRole("user")
discard duplicate.defineRole("user")
case duplicate.seal()
of Ok(_): check(false, "duplicate role must fail")
of Err(e): check(e.kind == aclDuplicateRole, "duplicate role reported")

let badGrant = newAcl()
discard badGrant.defineRole("user")
discard badGrant.assign("u1", "ghost")
case badGrant.seal()
of Ok(_): check(false, "unknown grant must fail")
of Err(e): check(e.kind == aclUnknownRole, "unknown grant reported")

echo "ok: " & $checks & " checks"