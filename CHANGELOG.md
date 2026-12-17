## [Unreleased]

### Fixed
- Treat a null in-memory `tenant_scope` on a newly created global role as the global scope during role assignment and removal. Database defaults are not guaranteed to be hydrated into a newly created Eloquent model.

# Changelog

## Unreleased

- Use the normalized string tenant scope as the canonical role tenant key, supporting UUID/ULID tenant identifiers without changing the legacy BIGINT tenant column.
- Keep tenant-scoped role relationships and role availability checks consistent with the normalized tenant key.
- Add a temporary supporting index before replacing the direct-permission pivot primary key so MySQL foreign keys remain valid during migration.
- Add regression coverage for UUID tenant role isolation.


## [0.4.5] - Consolidated QA

- Fixed guard leakage in Eloquent `whereHas()` relationship construction: temporary unpersisted Role/Permission models no longer inject their constructor's default `web` guard into API-guard existence queries.
- Retained guard filtering for direct relationships invoked on persisted Role and Permission instances.
- Added regression coverage for both `whereHas()` relationship directions and the complete API user → role → permission authorization path.
- No repository commits, pushes, or release tags have been created.

## [0.4.4] - Consolidated QA

- Fixed guard-aware `Role::permissions()` and `Permission::roles()` constraints to bind the current model's guard value instead of referencing an unjoined parent table.
- Added regression coverage proving both relationship directions bind the API guard as a value and execute successfully.
- Added a CI matrix for PHP 8.3/8.4, Laravel 12/13, and SQLite/MySQL/PostgreSQL.
- No repository commits, pushes, or release tags have been created.

## [0.4.0] - Consolidated QA build (2026-12-17)

### Fixed and hardened
- Enforce unique global and tenant role names consistently using a normalized `tenant_scope` key instead of nullable-column uniqueness semantics.
- Add a forward migration that backfills existing role tenant scopes, detects duplicate role definitions before enforcing uniqueness, and supports rollback.
- Keep `tenant_scope` synchronized whenever a Role model is saved.
- Scope Role-to-Permission and Permission-to-Role relationships to matching guards.
- Use database upsert for direct allow/deny pivot changes, honoring Laravel morph maps and avoiding read-then-insert races.
- Wrap multi-permission direct grants/denials and role permission synchronization in transactions.
- Reject permission assignment/revocation through unsaved Role instances.
- Make test database configuration selectable for SQLite, MySQL, and PostgreSQL.
- Add CI coverage matrix for PHP 8.3/8.4, Laravel 12/13, and SQLite/MySQL/PostgreSQL.
- Add regression coverage for role uniqueness, tenant scope updates, morph maps, guard-filtered relationships, unsaved roles, guest middleware, and role uniqueness upgrades.

### Compatibility note
- Existing installations must run the new role tenant-scope migration. Resolve any duplicate global role names for the same guard before rerunning the migration. Back up the database before applying migrations.
- This consolidated build has not been executed against MySQL/PostgreSQL or Laravel 12/13 in this environment; the new CI matrix is intended to perform those checks.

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


## v0.4.1 - Guard relationship regression fix (QA)

- Fixed Role::permissions() and Permission::roles() to compare the related models' guard_name columns instead of capturing the default guard from a newly instantiated Eloquent model.
- Added regression assertions for both relationship directions and API-guard permission checks.
- No release tag or repository changes have been made.

## [0.4.2] - Consolidated QA follow-up

### Fixed
- Corrected guard filtering in `Role::permissions()` and `Permission::roles()` to bind the parent model's actual `guard_name` value into the relationship query.
- Removed invalid cross-table `whereColumn` comparisons: the parent role/permission table is not part of the `BelongsToMany` relation's SQL query, which caused SQLite errors and would also fail on other SQL drivers.
- Retained support for configured custom Role and Permission models and their table names.

## [0.4.3] - QA

- Fixed guard-aware relationship constraints to compare the related model's `guard_name` column with the parent model's `guard_name` column using `whereColumn`.
- Corrected nested `whereHas('permissions')` authorization checks for non-default guards.
- Preserved configured custom role and permission table names in relationship constraints.
- Addresses the v0.4.2 regression where SQLite interpreted a column-qualified string value as an identifier and authorization returned false for API-guard permissions.


## [0.5.0] - Consolidated final compatibility QA

- Added a forward migration for a role-key lookup index on the role-permission pivot, improving the role-to-permission relationship query path without changing existing pivot data.
- Made user-to-role assignment and role-to-permission assignment conflict-safe and idempotent using database-native insert-or-ignore semantics.
- Serialized concurrent `syncRoles()` calls for the same persisted subject with a row lock inside the existing transaction on engines that support row-level locking.
- Added regression coverage for repeated assignment calls, immediate direct allow/deny/revoke behavior, pivot index creation/rollback, and custom pivot-column migrations.
- Removed the hard-coded PHPUnit `DB_CONNECTION=testing` environment value so the CI matrix can select SQLite, MySQL, or PostgreSQL through its job environment.
- Updated documentation for database-backed authorization (no cache), concurrency semantics, performance indexes, and release verification requirements.
