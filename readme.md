# ITMOSOFT Laravel Access Control

Reusable role-based and permission-based authorization for Laravel 12 and 13. Provides roles, permissions, polymorphic assignments, direct user grants and denials, Laravel Gate integration, route middleware, and optional tenant-scoped roles.

## Requirements
- PHP 8.3+
- Laravel 12 or 13
- A configured database connection

## Installation

```bash
composer require itmosoft/laravel-access-control
php artisan vendor:publish --tag=itmosoft-access-control-config
php artisan migrate
```

The package automatically loads its migration. Add `HasAccessControl` to the authenticatable model that needs roles and permissions:

```php
use ItmoSoft\AccessControl\Concerns\HasAccessControl;

class User extends Authenticatable
{
    use HasAccessControl;
}
```

## Create permissions and roles

```php
use ItmoSoft\AccessControl\Models\Permission;
use ItmoSoft\AccessControl\Models\Role;

Permission::firstOrCreate(['name' => 'orders.view', 'guard_name' => 'web'], ['display_name' => 'View orders', 'group' => 'Orders']);
Permission::firstOrCreate(['name' => 'orders.update', 'guard_name' => 'web'], ['display_name' => 'Update orders', 'group' => 'Orders']);

$manager = Role::firstOrCreate(['name' => 'order-manager', 'guard_name' => 'web'], ['display_name' => 'Order Manager']);
$manager->givePermissionTo('orders.view', 'orders.update');
$user->assignRole($manager);
```

## Authorization APIs

```php
$user->hasRole('order-manager');
$user->hasAnyRole('order-manager', 'store-manager');
$user->hasPermissionTo('orders.view');
$user->hasAnyPermission('orders.view', 'orders.update');
$user->hasAllPermissions('orders.view', 'orders.update');

$user->givePermissionTo('reports.export');
$user->denyPermissionTo('orders.delete'); // explicit user denial overrides role grants
$user->revokePermissionTo('reports.export');
$user->syncRoles('order-manager'); // atomic: failed validation preserves prior assignments
$user->removeRole('order-manager');
```

## Gates and middleware

When a permission record exists, the package's Gate::before integration checks it by permission name:

```php
Gate::authorize('orders.view');
```

Register middleware aliases automatically provided by the service provider:

```php
Route::middleware(['auth', 'permission:orders.view'])->group(function () {
    // protected routes
});
Route::middleware(['auth', 'role:order-manager'])->group(function () {
    // role-protected routes
});
```

For Livewire actions, always authorize inside the action or use Laravel policies/Gates; hiding a button is not authorization.

## Optional tenant-scoped roles

Roles expose a nullable `tenant_id`; global roles use an empty internal tenant scope. The normalized internal `tenant_scope` string is the canonical tenant key and supports integer, UUID, and ULID tenant identifiers while preserving the legacy numeric `tenant_id` database column for existing installations. For non-numeric identifiers, the physical `tenant_id` column remains null and the full identifier is stored in `tenant_scope`. Do not write `tenant_scope` directly. Configure `tenant_id_resolver` with a callable returning the trusted current tenant ID. Role lookup/assignment is scoped to global roles plus the active tenant. The package does not resolve tenants, create tenant contexts, or replace `itmosoft/laravel-multitenancy`.

```php
// config/access-control.php
 'tenant_id_resolver' => fn () => app(\App\Tenancy\CurrentTenant::class)->id(),
```

The package checks tenant compatibility when assigning a Role model instance and filters role relationships to global roles plus the active tenant's roles. Role names are unique within a guard and tenant scope, including the global scope. The internal `tenant_scope` key supports integer, UUID, and ULID tenant IDs for roles. Numeric IDs are also retained in the legacy unsigned-big-integer `tenant_id` column; non-numeric IDs are stored only in `tenant_scope`. Direct user grants and denials are also tenant-scoped: the pivot records the active tenant ID, and a direct grant/denial in one tenant does not carry into another. Without a tenant resolver, direct permissions use the global context. The tenant resolver must return a trusted server-side tenant ID; the host application remains responsible for tenant lifecycle and authorization of role administration.

## Configuration

- `table_prefix` and `tables`: database table names. Values in `tables` are suffixes appended to `table_prefix`.
- `column_names`: configurable model morph key and role/permission pivot keys.
- `models`: replaceable Role and Permission classes extending the package models.
- `default_guard`: default auth guard.
- `tenant_id_resolver`: optional trusted tenant ID callback.
- `register_gate_check`: enable/disable Gate integration. When enabled, a permission record reserves the matching Gate ability name; a user without that permission is denied by the package's `Gate::before` callback. Avoid reusing permission names for unrelated policy abilities, or disable this integration and authorize through your own policies/Gates.

## Security notes

- Never trust role IDs, permission names, or tenant IDs supplied by a client without server-side authorization.
- Protect role/permission administration with a dedicated high-trust permission.
- Use policies or explicit `authorize()` calls inside Livewire actions and jobs.
- Direct user `deny` overrides both direct grants and role grants.
- The package does not provide an admin UI, user provisioning, password management, or tenant resolution.
- Use transactions around multi-step role/permission administration.

## Cache behavior

Authorization checks are currently evaluated against the database; there is intentionally no permission-result cache in this release. This avoids stale authorization after grants, denials, role changes, or revocations. The manager exposes a cache-invalidation extension point for a future cache implementation. Direct permission writes use a database upsert, repeated role and role-permission assignments use conflict-safe inserts, and role synchronization locks the subject row within a transaction on database engines that support row locks. The role-permission pivot has a dedicated role-key lookup index so both directions of the many-to-many relationship can use an index.

## Tests

```bash
composer validate --strict
composer install
composer test
```

The GitHub Actions workflow runs the suite across PHP 8.3/8.4, Laravel 12/13, and SQLite/MySQL 8.4/PostgreSQL 16. The workflow selects Orchestra Testbench 10 for Laravel 12 and Testbench 11 for Laravel 13, then resolves the matching Illuminate dependencies for each matrix job. The current consolidated QA suite contains 48 feature tests. Local tests default to SQLite; set `DB_CONNECTION`, `DB_HOST`, `DB_PORT`, `DB_DATABASE`, `DB_USERNAME`, and `DB_PASSWORD` to run against another driver. The test bootstrap honors the external `DB_CONNECTION` value so the CI matrix actually exercises each configured database.

## License
MIT

### Per-model guard names

If the authenticatable model has a `guard_name` attribute, the package uses that value for role and permission checks. Otherwise it falls back to `access-control.default_guard`. Role model instances from a different guard are rejected during assignment and removal.

## Upgrading direct-permission tenant scope

The package's forward migrations add `tenant_id` to the direct-permission pivot and rebuild its primary key, then add the normalized role tenant key and enforce global/per-tenant role-name uniqueness. Existing rows receive the empty-string global tenant key, preserving their current allow/deny effect. The role uniqueness migration backfills existing role tenant scopes. If it finds duplicate global roles (which nullable SQL unique indexes may have allowed), it stops with an error; resolve those duplicates before rerunning the migration. To locate them, group the roles table by `name` and `guard_name` where `tenant_id IS NULL`, and remove or rename duplicates. The internal `tenant_scope` column is maintained by the Role model and must not be set manually. Update `tenant_id` through a Role model instance and save it; bulk query-builder updates bypass model events and will not recalculate `tenant_scope`. Back up the database before deploying migrations. If you roll back after creating tenant-specific direct assignments, review those records first: removing tenant scope can make otherwise distinct assignments collide under the legacy primary key.

### Object-based checks

When passing a `Role` or `Permission` model instance to `hasRole()` or `hasPermissionTo()`, the package checks that exact record and its guard. A same-named record belonging to another guard (or a role outside the active tenant relationship) does not satisfy the check. String arguments continue to resolve by name within the current guard and tenant context.


### Permission model object guard validation

When passing a `Permission` model instance to `givePermissionTo()`, `denyPermissionTo()`, `revokePermissionTo()`, or a Role permission method, the package validates that the persisted permission belongs to the target guard. A same-named permission from another guard is rejected; use the permission name when you intend normal lookup within the target guard.


### Role object assignment validation

When assigning a `Role` object, the package requires a persisted instance of the configured role model. The row must still exist in the configured role table, match the user's guard, and be available in the active tenant context. Use a role name when you want the package to resolve the configured model automatically.


### Configured model object validation

Object-based role and permission operations require instances of the model classes configured in `access-control.models`. This applies to role assignment, removal and checks, as well as direct permission assignment and checks. Use names when you want the package to resolve records through the configured models.


## Concurrency and database performance

- Direct user permission effects are written with a single upsert against the composite pivot key. Concurrent allow/deny writes for the same subject, permission, and tenant resolve to one row; the last committed write determines the final effect.
- Role assignment and role-permission assignment use conflict-safe inserts, making repeated or concurrent duplicate grants idempotent.
- `syncRoles()` locks the persisted subject row inside its transaction on MySQL and PostgreSQL before detaching/replacing the current tenant-visible role assignments. SQLite does not provide row-level `FOR UPDATE`; the transaction still protects rollback atomicity, but SQLite should not be treated as a concurrency stress-test substitute for the production engine.
- The role-permission pivot has an index on the role foreign key. The permission foreign key is the leading column of the pivot primary key. Direct permission pivots are indexed by model type, model key, and tenant key.
- There is no application cache to invalidate. Permission changes are visible on the next database-backed check. This trades some read performance for predictable revocation semantics.

## Final QA scope

The consolidated QA workflow covers Laravel 12/13 and PHP 8.3/8.4 on SQLite, MySQL 8.4, and PostgreSQL 16. It executes the same feature suite against each database, including schema creation, migration rollback/recreation, custom table/pivot names, tenant migrations, and conflict-safe assignment behavior. A configured workflow is not itself proof of compatibility: release only after all matrix jobs complete successfully.
