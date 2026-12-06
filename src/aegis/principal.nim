## aegis/principal — the authenticated subject.
##
## A Principal is what authentication produces and authorization consumes.
## It carries no credential: no password, token or cookie value.

import std/tables

type
  PrincipalKind* = enum
    pkUser, pkService, pkApiKey

  Principal* = object
    publicId*: string
    kind*: PrincipalKind
    roles*: seq[string]
    scope*: string
    attrs*: Table[string, string]
    authVersion*: int64

const globalScope* = ""

proc containsStr(s: seq[string]; value: string): bool =
  var i = 0
  while i < s.len:
    if s[i] == value: return true
    inc i
  result = false

proc newPrincipal*(publicId: string; kind = pkUser; scope = globalScope): Principal =
  ## A principal with an initialized attribute table. A default Table is not
  ## writable, so callers must start here (or from a principal they already
  ## own).
  Principal(publicId: publicId, kind: kind, roles: @[], scope: scope,
            attrs: initTable[string, string](), authVersion: 0)

proc isAuthenticated*(p: Principal): bool =
  p.publicId.len > 0

proc withRoles*(p: Principal; roles: seq[string]): Principal =
  result = p
  result.roles = roles

proc withAttr*(p: Principal; key, value: string): Principal =
  result = p
  if result.attrs.len == 0:
    result.attrs = initTable[string, string]()
  result.attrs[key] = value

proc attr*(p: Principal; key: string): string =
  result = p.attrs.getOrDefault(key, "")

proc hasRole*(p: Principal; role: string): bool =
  containsStr(p.roles, role)

proc hasAnyRole*(p: Principal; roles: seq[string]): bool =
  var i = 0
  while i < roles.len:
    if containsStr(p.roles, roles[i]): return true
    inc i
  result = false