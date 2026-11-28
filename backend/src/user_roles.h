#pragma once
// ─── EndoriumFort — assignable user roles
// Kept free of other includes so the settings catalog can use it.

#include <string>
#include <vector>

// Roles an account can hold: the user admin screen, directory and SSO
// mappings, and SCIM provisioning all accept exactly these. "workspace" is the
// non-technical user of the Workspace portal (frontend/src/features/workspace);
// its default permissions are in default_permissions_for_role() (utils.h).
inline const std::vector<std::string> &assignable_user_roles() {
  static const std::vector<std::string> roles = {"operator", "admin", "auditor",
                                                 "workspace"};
  return roles;
}
