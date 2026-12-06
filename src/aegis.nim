## aegis — authorization for Nimony.
##
## Principals, roles, grants and decisions. A leaf: std only, never HTTP,
## SQL, sessions or tokens.
##
## ```nim
## import aegis
##
## let acl = newAcl()
## acl.defineRole("user", permissions = @["posts.read"])
## acl.defineRole("editor", permissions = @["posts.update"],
##                inherits = @["user"])
## acl.assign("usr_ada", "editor")
## discard acl.seal()
##
## let p = newPrincipal("usr_ada").withRoles(acl.rolesFor("usr_ada"))
## assert acl.can(p, "posts.update")   # inherited from user
## assert not acl.can(p, "posts.delete")
## ```

import aegis/[principal, decision, roles, grant_source]
export principal
export decision
export roles
export grant_source