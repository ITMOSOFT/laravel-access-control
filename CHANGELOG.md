## [0.3.11] - 2026-12-17

### Fixed
- Enforced configured model classes when removing or checking Role objects.
- Enforced the configured Permission model class for object-based permission checks and assignments.
- Added regression coverage for objects instantiated from non-configured base models.

# Changelog

## [0.3.9] - QA

- Reject Permission model objects whose guard does not match the target user's or role's guard.
- Verify object arguments refer to a persisted permission row in the configured permission model.
- Prevent silently assigning a same-named permission from a different guard.
- Add regression tests for direct-user and role permission assignment using cross-guard objects.

## [0.3.7] - QA

- Add an upgrade-path regression test using a pre-existing direct-permission pivot table with a populated denial row.
- Verify the forward migration preserves existing rows as global assignments and adds tenant scope to the primary key.
- Verify rollback restores the legacy key shape without losing the existing permission effect.

# Changelog

## [0.3.5] - QA

- Make `syncRoles()` replace only roles visible in the active tenant context.
- Preserve role assignments belonging to other tenants when synchronizing roles.
- Add a regression test covering global, active-tenant, and other-tenant assignments.

# Changelog

## [0.3.3] - QA

- Make `syncRoles()` atomic so an invalid requested role cannot erase existing assignments.
- Add a regression test for failed role synchronization.
- Use explicit, table-specific, length-safe names for secondary indexes and foreign keys in custom schemas.
- Expand CI to test Laravel 12 and 13 on PHP 8.3 and 8.4 using their matching Orchestra Testbench major versions.

# Changelog

## Unreleased

- Generate table-specific, length-safe index names to prevent collisions when multiple configured schemas are created in the same database.
- Extend the custom-schema migration test to verify rollback and recreation.
- Honor configured role and permission pivot column names in migrations and Eloquent relationships.
- Resolve configured custom Role and Permission model classes for role assignment and permission lookup.
- Add tests for custom model classes, custom table prefixes, custom table names, pivot columns, and migration rollback.

## Unreleased

- Reject assignment of Role model instances whose guard differs from the user's guard.
- Expand tests for guard-safe role assignment and role-or-permission middleware.
- Clarify tenant resolver trust requirements and current non-cached authorization behavior.

## Unreleased

- Expanded feature coverage for direct grants/revocations, role sync/removal, guard isolation, Laravel Gate integration, role and permission middleware, and tenant-scoped role behavior.
- Retained the v0.1.3 fixes for manager namespace resolution and test user timestamps.

## Unreleased

- Fixed the Role model's AccessControlManager namespace import.
- Added timestamps to the test users table so Eloquent test records can be created.

## Unreleased
- Initial package implementation for Laravel 12 and 13.
## [0.3.2] - QA

- Read the user's `guard_name` from Eloquent attributes so per-model guards are respected.
- Reject removal of Role model instances from a different guard.
- Added regression tests for both guard edge cases.

## v0.3.4 - QA migration capture fix

- Fixed the `role_has_permissions` migration callback to capture the table-specific index-name generator.
- Reviewed all migration schema callbacks for missing closure captures.
- No API or schema behavior changes beyond making the migration execute correctly.

## 0.3.6 - QA

- Scope direct user permission grants and denials to the active tenant context.
- Keep role tenant IDs on the existing unsigned-big-integer schema; direct-permission tenant keys are stored as strings to support integer and string resolver values.
- Keep generated index and constraint names within PostgreSQL's 63-character identifier limit.
- Add a forward migration that scopes existing direct-permission pivot records to a global/tenant context without requiring a fresh database.
- Add a forward migration for existing installations and tenant-isolation regression coverage.

## v0.3.8 (QA)
- Role and permission object checks now validate the exact model ID and guard, avoiding false positives when another guard has a same-named role or permission.
- Added regression tests for same-name role and permission objects across guards.


## v0.3.10 (QA)

- Reject unsaved role objects during role assignment.
- Require role objects to match the configured role model.
- Verify the exact role row exists in the configured role store, has the target guard, and is available in the active tenant context before attaching it.
- Added regression tests for unsaved and non-configured role objects.
