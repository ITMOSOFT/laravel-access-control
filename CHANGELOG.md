# Changelog

## Unreleased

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