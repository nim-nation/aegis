## aegis/roles — roles, permissions, grants and the role graph.
##
## Roles are named sets of permissions that may inherit from other roles.
## A Grant binds a subject (public id) to a role, optionally inside a scope.
## Everything is default-deny: an unknown role or permission never allows.

import std/[tables, result]
import ./principal
import ./decision

type
  RoleDef* = object
    name*: string
    permissions*: seq[string]
    inherits*: seq[string]

  Grant* = object
    subject*: string
    role*: string
    scope*: string

  AclErrorKind* = enum
    aclUnknownRole, aclUnknownParent, aclCycle, aclDuplicateRole

  AclError* = object
    kind*: AclErrorKind
    detail*: string

  Acl* = ref object
    roles*: Table[string, RoleDef]
    grants*: seq[Grant]
    duplicates: seq[string]

proc aclError*(kind: AclErrorKind; detail: string): AclError =
  AclError(kind: kind, detail: detail)

proc newAcl*(): Acl =
  Acl(roles: initTable[string, RoleDef](), grants: @[])

proc containsStr(s: seq[string]; value: string): bool =
  var i = 0
  while i < s.len:
    if s[i] == value: return true
    inc i
  result = false

proc defineRole*(a: Acl; name: string;
                 permissions: seq[string] = @[];
                 inherits: seq[string] = @[]): Acl =
  ## Define a role. Defining the same name twice is a configuration error
  ## that `seal` reports; it is not a silent replace.
  if a.roles.hasKey(name):
    var seen = false
    var i = 0
    while i < a.duplicates.len:
      if a.duplicates[i] == name: seen = true
      inc i
    if not seen:
      a.duplicates.add name
  a.roles[name] = RoleDef(name: name, permissions: permissions,
                          inherits: inherits)
  result = a

proc assign*(a: Acl; subject, role: string; scope = globalScope): Acl =
  ## Bind a subject to a role. An empty scope is global; a non-empty scope
  ## only applies when the request selects that scope.
  a.grants.add Grant(subject: subject, role: role, scope: scope)
  result = a

proc expandRoles(a: Acl; direct: seq[string]): seq[string] =
  ## Breadth-first closure over `inherits`. Unknown names are ignored here;
  ## `seal` is the place that reports them.
  result = @[]
  var queue = direct
  var i = 0
  while i < queue.len:
    let name = queue[i]
    inc i
    if containsStr(result, name): continue
    if not a.roles.hasKey(name): continue
    result.add name
    let def = a.roles.getOrDefault(name)
    for parent in def.inherits:
      queue.add parent

proc visitRole(a: Acl; name: string; state: var Table[string, int];
               errs: var seq[AclError]) =
  if errs.len > 0: return
  let st = state.getOrDefault(name)
  if st == 1:
    errs.add aclError(aclCycle, name)
    return
  if st == 2: return
  state[name] = 1
  let def = a.roles.getOrDefault(name)
  for parent in def.inherits:
    if not a.roles.hasKey(parent):
      errs.add aclError(aclUnknownParent, name & " -> " & parent)
      return
    visitRole(a, parent, state, errs)
  state[name] = 2

proc seal*(a: Acl): Result[bool, AclError] =
  ## Validate the role graph: every parent exists and there is no cycle.
  ## Every grant must point at a defined role.
  var errs: seq[AclError] = @[]
  var state = initTable[string, int]()
  if a.duplicates.len > 0:
    errs.add aclError(aclDuplicateRole, a.duplicates[0])
  for (name, _) in uncheckedBorrow(a.roles).pairs:
    visitRole(a, name, state, errs)
    if errs.len > 0: break
  if errs.len == 0:
    var i = 0
    while i < a.grants.len:
      if not a.roles.hasKey(a.grants[i].role):
        errs.add aclError(aclUnknownRole, a.grants[i].role)
        break
      inc i
  if errs.len > 0:
    result = err[bool, AclError](errs[0])
  else:
    result = ok[bool, AclError](true)

proc rolesFor*(a: Acl; subject: string; scope = globalScope): seq[string] =
  ## Effective roles for a subject in a scope: matching grants plus every
  ## inherited role. A global grant applies everywhere; a scoped grant only
  ## when its scope is selected.
  var direct: seq[string] = @[]
  var i = 0
  while i < a.grants.len:
    let g = a.grants[i]
    if g.subject == subject and (g.scope.len == 0 or g.scope == scope):
      if not containsStr(direct, g.role):
        direct.add g.role
    inc i
  result = expandRoles(a, direct)

proc permissionsFor*(a: Acl; roles: seq[string]): seq[string] =
  ## Permission closure for a role set. Direct and inherited permissions,
  ## deduplicated.
  let expanded = expandRoles(a, roles)
  result = @[]
  var i = 0
  while i < expanded.len:
    let def = a.roles.getOrDefault(expanded[i])
    for permission in def.permissions:
      if not containsStr(result, permission):
        result.add permission
    inc i

proc can*(a: Acl; p: Principal; permission: string): bool =
  ## Check a permission against the roles already carried by the principal.
  ## Default deny: no principal, no roles, no permission, no allow.
  if p.publicId.len == 0: return false
  result = containsStr(permissionsFor(a, p.roles), permission)

proc canFor*(a: Acl; p: Principal; permission: string; scope: string): bool =
  ## Load the subject's roles in `scope` and check the permission there.
  if p.publicId.len == 0: return false
  result = containsStr(permissionsFor(a, rolesFor(a, p.publicId, scope)),
                       permission)

proc decide*(a: Acl; p: Principal; permission: string): Decision =
  if can(a, p, permission):
    result = allow(permission)
  else:
    result = deny("missing_permission:" & permission)