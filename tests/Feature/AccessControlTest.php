<?php

namespace ItmoSoft\AccessControl\Tests\Feature;

use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\DB;
use Illuminate\Database\QueryException;
use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Support\Facades\Route;
use ItmoSoft\AccessControl\Concerns\HasAccessControl;
use ItmoSoft\AccessControl\Models\Permission;
use ItmoSoft\AccessControl\Models\Role;
use ItmoSoft\AccessControl\Tests\TestCase;
use Illuminate\Auth\Access\AuthorizationException;
use InvalidArgumentException;

class TestUser extends Authenticatable
{
    use HasAccessControl;

    protected $table = 'users';
    protected $guarded = [];
}

class CustomRole extends Role {}
class CustomPermission extends Permission {}

class AccessControlTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $schema = $this->app['db']->connection()->getSchemaBuilder();
        foreach ([
            'itmosoft_model_has_permissions',
            'itmosoft_model_has_roles',
            'itmosoft_role_has_permissions',
            'itmosoft_permissions',
            'itmosoft_roles',
            'users',
            'migrations',
        ] as $table) {
            $schema->dropIfExists($table);
        }

        $schema->create('users', function ($table) {
            $table->id();
            $table->string('name')->nullable();
            $table->string('guard_name')->nullable();
            $table->timestamps();
        });

        $this->artisan('migrate')->run();
    }

    public function test_role_permission_grants_access(): void
    {
        $permission = Permission::create(['name' => 'orders.view', 'guard_name' => 'web']);
        $role = Role::create(['name' => 'order-manager', 'guard_name' => 'web']);
        $role->givePermissionTo($permission);
        $user = TestUser::create(['name' => 'Test']);
        $user->assignRole($role);

        $this->assertTrue($user->hasRole('order-manager'));
        $this->assertTrue($user->hasPermissionTo('orders.view'));
    }

    public function test_direct_denial_overrides_role_grant(): void
    {
        $permission = Permission::create(['name' => 'orders.delete', 'guard_name' => 'web']);
        $role = Role::create(['name' => 'manager', 'guard_name' => 'web']);
        $role->givePermissionTo($permission);
        $user = TestUser::create(['name' => 'Test']);
        $user->assignRole($role)->denyPermissionTo('orders.delete');

        $this->assertFalse($user->hasPermissionTo('orders.delete'));
    }

    public function test_unknown_permissions_are_rejected(): void
    {
        $user = TestUser::create(['name' => 'Test']);

        $this->expectException(InvalidArgumentException::class);
        $user->givePermissionTo('missing.permission');
    }

    public function test_direct_permission_grant_and_revoke_work(): void
    {
        Permission::create(['name' => 'reports.export', 'guard_name' => 'web']);
        $user = TestUser::create(['name' => 'Test']);

        $user->givePermissionTo('reports.export');
        $this->assertTrue($user->hasPermissionTo('reports.export'));

        $user->revokePermissionTo('reports.export');
        $this->assertFalse($user->hasPermissionTo('reports.export'));
    }

    public function test_direct_denial_can_be_revoked_to_restore_role_grant(): void
    {
        $permission = Permission::create(['name' => 'orders.update', 'guard_name' => 'web']);
        $role = Role::create(['name' => 'editor', 'guard_name' => 'web']);
        $role->givePermissionTo($permission);
        $user = TestUser::create(['name' => 'Test']);
        $user->assignRole($role)->denyPermissionTo('orders.update');

        $this->assertFalse($user->hasPermissionTo('orders.update'));

        $user->revokePermissionTo('orders.update');
        $this->assertTrue($user->hasPermissionTo('orders.update'));
    }

    public function test_role_can_be_removed_and_synced(): void
    {
        Permission::create(['name' => 'orders.view', 'guard_name' => 'web']);
        $first = Role::create(['name' => 'viewer', 'guard_name' => 'web']);
        $second = Role::create(['name' => 'manager', 'guard_name' => 'web']);
        $user = TestUser::create(['name' => 'Test']);

        $user->assignRole($first);
        $this->assertTrue($user->hasRole('viewer'));

        $user->syncRoles($second);
        $this->assertFalse($user->hasRole('viewer'));
        $this->assertTrue($user->hasRole('manager'));

        $user->removeRole('manager');
        $this->assertFalse($user->hasRole('manager'));
    }

    public function test_sync_roles_preserves_existing_roles_when_a_requested_role_is_invalid(): void
    {
        $existing = Role::create(['name' => 'existing-role', 'guard_name' => 'web']);
        $user = TestUser::create(['name' => 'Test']);
        $user->assignRole($existing);

        try {
            $user->syncRoles('missing-role');
            $this->fail('Expected an unknown role to be rejected.');
        } catch (\Illuminate\Database\Eloquent\ModelNotFoundException $exception) {
            $this->assertTrue($user->fresh()->hasRole('existing-role'));
        }
    }

    public function test_sync_roles_preserves_assignments_from_other_tenants(): void
    {
        $tenantId = 42;
        $this->app['config']->set('access-control.tenant_id_resolver', function () use (&$tenantId) {
            return $tenantId;
        });

        $globalRole = Role::create(['name' => 'global-viewer', 'guard_name' => 'web']);
        $tenantRole = Role::create(['name' => 'tenant-editor', 'guard_name' => 'web', 'tenant_id' => 42]);
        $replacementRole = Role::create(['name' => 'tenant-manager', 'guard_name' => 'web', 'tenant_id' => 42]);
        $otherTenantRole = Role::create(['name' => 'other-tenant-admin', 'guard_name' => 'web', 'tenant_id' => 99]);
        $user = TestUser::create(['name' => 'Tenant user']);

        // A newly-created global role may still have a null tenant_scope
        // in its in-memory attributes because the empty-string default is
        // supplied by the database, not hydrated back into the model.
        $this->assertNull($globalRole->tenant_scope);
        $user->assignRole($globalRole, $tenantRole);

        $tenantId = 99;
        $user->assignRole($otherTenantRole);

        $tenantId = 42;
        $user->syncRoles($replacementRole);

        $this->assertFalse($user->hasRole('global-viewer'));
        $this->assertFalse($user->hasRole('tenant-editor'));
        $this->assertTrue($user->hasRole('tenant-manager'));

        $tenantId = 99;
        $this->assertTrue($user->hasRole('other-tenant-admin'));
    }

    public function test_permissions_are_isolated_by_guard(): void
    {
        Permission::create(['name' => 'api.orders.view', 'guard_name' => 'api']);
        $user = TestUser::create(['name' => 'Test']);

        $this->assertFalse($user->hasPermissionTo('api.orders.view'));

        $this->expectException(InvalidArgumentException::class);
        $user->givePermissionTo('api.orders.view');
    }

    public function test_laravel_gate_integration_checks_registered_permissions(): void
    {
        Permission::create(['name' => 'orders.approve', 'guard_name' => 'web']);
        $user = TestUser::create(['name' => 'Test']);
        $user->givePermissionTo('orders.approve');

        $this->assertTrue(Gate::forUser($user)->allows('orders.approve'));
        $this->assertFalse(Gate::forUser($user)->allows('orders.refund'));
    }

    public function test_permission_middleware_allows_and_denies_requests(): void
    {
        Permission::create(['name' => 'dashboard.view', 'guard_name' => 'web']);
        Route::middleware('permission:dashboard.view')->get('/access-control-test', fn () => response('ok'));

        $user = TestUser::create(['name' => 'Test']);
        $this->actingAs($user)->get('/access-control-test')->assertForbidden();

        $user->givePermissionTo('dashboard.view');
        $this->actingAs($user)->get('/access-control-test')->assertOk()->assertSeeText('ok');
    }

    public function test_role_middleware_allows_assigned_role(): void
    {
        Role::create(['name' => 'admin', 'guard_name' => 'web']);
        Route::middleware('role:admin')->get('/role-access-control-test', fn () => response('ok'));

        $user = TestUser::create(['name' => 'Test']);
        $this->actingAs($user)->get('/role-access-control-test')->assertForbidden();

        $user->assignRole('admin');
        $this->actingAs($user)->get('/role-access-control-test')->assertOk();
    }


    public function test_role_assignment_rejects_a_different_guard(): void
    {
        $apiRole = Role::create(['name' => 'api-admin', 'guard_name' => 'api']);
        $user = TestUser::create(['name' => 'Test']);

        $this->expectException(AuthorizationException::class);
        $user->assignRole($apiRole);
    }

    public function test_role_assignment_rejects_an_unsaved_role_object(): void
    {
        $user = TestUser::create(['name' => 'Test']);
        $unsavedRole = new Role(['name' => 'temporary-admin', 'guard_name' => 'web']);

        $this->expectException(AuthorizationException::class);
        $user->assignRole($unsavedRole);
    }

    public function test_role_assignment_rejects_an_object_outside_the_configured_role_model(): void
    {
        $this->app['config']->set('access-control.models.role', CustomRole::class);
        $baseRole = Role::create(['name' => 'base-admin', 'guard_name' => 'web']);
        $user = TestUser::create(['name' => 'Test']);

        $this->expectException(AuthorizationException::class);
        $user->assignRole($baseRole);
    }

    public function test_role_or_permission_middleware_accepts_either_ability(): void
    {
        Permission::create(['name' => 'reports.view', 'guard_name' => 'web']);
        Role::create(['name' => 'report-manager', 'guard_name' => 'web']);
        Route::middleware('role_or_permission:report-manager,reports.view')
            ->get('/role-or-permission-test', fn () => response('ok'));

        $user = TestUser::create(['name' => 'Test']);
        $user->givePermissionTo('reports.view');

        $this->actingAs($user)->get('/role-or-permission-test')
            ->assertOk()
            ->assertSeeText('ok');
    }

    public function test_role_assignment_by_name_respects_the_active_guard(): void
    {
        Role::create(['name' => 'operator', 'guard_name' => 'api']);
        $user = TestUser::create(['name' => 'Test']);

        $this->expectException(\Illuminate\Database\Eloquent\ModelNotFoundException::class);
        $user->assignRole('operator');
    }


    public function test_custom_model_classes_are_used_for_relationships_and_permission_lookup(): void
    {
        $this->app['config']->set('access-control.models.role', CustomRole::class);
        $this->app['config']->set('access-control.models.permission', CustomPermission::class);

        $permission = CustomPermission::create(['name' => 'custom.view', 'guard_name' => 'web']);
        $role = CustomRole::create(['name' => 'custom-manager', 'guard_name' => 'web']);
        $role->givePermissionTo('custom.view');

        $user = TestUser::create(['name' => 'Test']);
        $user->assignRole('custom-manager');

        $this->assertInstanceOf(CustomRole::class, $user->roles()->first());
        $this->assertInstanceOf(CustomPermission::class, $role->permissions()->first());
        $this->assertTrue($user->hasPermissionTo('custom.view'));
    }

    public function test_custom_table_prefix_and_pivot_column_names_are_supported_by_migration(): void
    {
        $this->app['config']->set('access-control.table_prefix', 'qa_acl_');
        $this->app['config']->set('access-control.tables', [
            'roles' => 'user_roles',
            'permissions' => 'user_permissions',
            'model_has_roles' => 'user_role_assignments',
            'model_has_permissions' => 'user_permission_assignments',
            'role_has_permissions' => 'role_permission_assignments',
        ]);
        $this->app['config']->set('access-control.column_names', [
            'model_morph_key' => 'subject_id',
            'role_pivot_key' => 'acl_role_id',
            'permission_pivot_key' => 'acl_permission_id',
        ]);

        $migration = require __DIR__.'/../../database/migrations/2026_01_01_000001_create_itmosoft_access_control_tables.php';
        $migration->up();
        $tenantMigration = require __DIR__.'/../../database/migrations/2026_01_02_000001_add_tenant_scope_to_direct_permissions.php';
        $tenantMigration->up();
        $roleScopeMigration = require __DIR__.'/../../database/migrations/2026_01_03_000001_enforce_tenant_aware_role_uniqueness.php';
        $roleScopeMigration->up();
        $rolePermissionIndexMigration = require __DIR__.'/../../database/migrations/2026_01_04_000001_add_role_permission_lookup_index.php';
        $rolePermissionIndexMigration->up();

        $schema = $this->app['db']->connection()->getSchemaBuilder();
        foreach ([
            'qa_acl_user_roles',
            'qa_acl_user_permissions',
            'qa_acl_user_role_assignments',
            'qa_acl_user_permission_assignments',
            'qa_acl_role_permission_assignments',
        ] as $table) {
            $this->assertTrue($schema->hasTable($table), "Expected {$table} to exist.");
        }

        $this->assertTrue($schema->hasColumn('qa_acl_user_role_assignments', 'subject_id'));
        $this->assertTrue($schema->hasColumn('qa_acl_user_role_assignments', 'acl_role_id'));
        $this->assertTrue($schema->hasColumn('qa_acl_role_permission_assignments', 'acl_role_id'));
        $this->assertTrue($schema->hasColumn('qa_acl_role_permission_assignments', 'acl_permission_id'));
        $this->assertTrue($schema->hasColumn('qa_acl_user_permission_assignments', 'tenant_id'));

        // Exercise the package mutators against the configured table and pivot
        // names, not just the schema, so custom installations are covered.
        $this->app['config']->set('access-control.models.role', CustomRole::class);
        $this->app['config']->set('access-control.models.permission', CustomPermission::class);
        $permission = CustomPermission::create(['name' => 'custom.role.view', 'guard_name' => 'web']);
        $directPermission = CustomPermission::create(['name' => 'custom.direct.view', 'guard_name' => 'web']);
        $customRole = CustomRole::create(['name' => 'custom-role', 'guard_name' => 'web']);
        $customRole->givePermissionTo($permission);
        $user = TestUser::create(['name' => 'Custom schema user']);
        $user->assignRole($customRole);
        $user->givePermissionTo($directPermission);

        $this->assertTrue($user->hasRole('custom-role'));
        $this->assertTrue($user->hasPermissionTo('custom.role.view'));
        $this->assertTrue($user->hasPermissionTo('custom.direct.view'));
        $this->assertSame(1, DB::table('qa_acl_role_permission_assignments')->where('acl_role_id', $customRole->getKey())->where('acl_permission_id', $permission->getKey())->count());
        $this->assertSame(1, DB::table('qa_acl_user_role_assignments')->where('acl_role_id', $customRole->getKey())->where('subject_id', $user->getKey())->count());

        $rolePermissionIndexMigration->down();
        $roleScopeMigration->down();
        $tenantMigration->down();
        $migration->down();
        foreach ([
            'qa_acl_user_roles',
            'qa_acl_user_permissions',
            'qa_acl_user_role_assignments',
            'qa_acl_user_permission_assignments',
            'qa_acl_role_permission_assignments',
        ] as $table) {
            $this->assertFalse($schema->hasTable($table), "Expected {$table} to be dropped.");
        }

        // A rollback must release all table/index names so the migration is repeatable.
        $migration->up();
        $tenantMigration->up();
        $roleScopeMigration->up();
        $rolePermissionIndexMigration->up();
        foreach ([
            'qa_acl_user_roles',
            'qa_acl_user_permissions',
            'qa_acl_user_role_assignments',
            'qa_acl_user_permission_assignments',
            'qa_acl_role_permission_assignments',
        ] as $table) {
            $this->assertTrue($schema->hasTable($table), "Expected {$table} to be recreated.");
        }
        $rolePermissionIndexMigration->down();
        $roleScopeMigration->down();
        $tenantMigration->down();
        $migration->down();
    }


    public function test_model_guard_name_attribute_is_used_for_role_and_permission_checks(): void
    {
        Permission::create(['name' => 'api.orders.view', 'guard_name' => 'api']);
        $role = Role::create(['name' => 'api-manager', 'guard_name' => 'api']);
        $role->givePermissionTo('api.orders.view');

        $user = TestUser::create(['name' => 'API user', 'guard_name' => 'api']);
        $user->assignRole('api-manager');

        $this->assertSame('api', $user->getDefaultGuardName());
        $this->assertTrue($user->hasRole('api-manager'));
        $this->assertTrue($role->permissions()->where('name', 'api.orders.view')->exists());
        $this->assertTrue(Permission::query()->where('name', 'api.orders.view')->firstOrFail()->roles()->where('name', 'api-manager')->exists());
        $this->assertTrue($user->hasPermissionTo('api.orders.view'));
    }


    public function test_guard_filtered_relationships_bind_the_parent_guard_as_a_value(): void
    {
        $permission = Permission::create(['name' => 'api.relationship.view', 'guard_name' => 'api']);
        $role = Role::create(['name' => 'api-relationship-reader', 'guard_name' => 'api']);
        $role->givePermissionTo($permission);

        $roleQuery = $role->permissions()->where('name', 'api.relationship.view');
        $permissionQuery = $permission->roles()->where('name', 'api-relationship-reader');

        $this->assertContains('api', $roleQuery->getBindings());
        $this->assertContains('api', $permissionQuery->getBindings());
        $this->assertTrue($roleQuery->exists());
        $this->assertTrue($permissionQuery->exists());
    }

    public function test_where_has_relationships_do_not_apply_temporary_models_default_guard(): void
    {
        $permission = Permission::create(['name' => 'api.where-has.view', 'guard_name' => 'api']);
        $role = Role::create(['name' => 'api-where-has-reader', 'guard_name' => 'api']);
        $role->givePermissionTo($permission);

        // Eloquent creates temporary Role/Permission instances inside whereHas.
        // Their constructor default must not override the outer API guard.
        $this->assertTrue(Role::query()
            ->where('name', 'api-where-has-reader')
            ->where('guard_name', 'api')
            ->whereHas('permissions', fn ($query) => $query->where('name', 'api.where-has.view')->where('guard_name', 'api'))
            ->exists());

        $this->assertTrue(Permission::query()
            ->where('name', 'api.where-has.view')
            ->where('guard_name', 'api')
            ->whereHas('roles', fn ($query) => $query->where('name', 'api-where-has-reader')->where('guard_name', 'api'))
            ->exists());

        $user = TestUser::create(['name' => 'API where-has user', 'guard_name' => 'api']);
        $user->assignRole('api-where-has-reader');
        $this->assertTrue($user->hasPermissionTo('api.where-has.view'));
    }

    public function test_permission_object_from_another_guard_cannot_be_assigned_directly_to_a_user(): void
    {
        $webPermission = Permission::create(['name' => 'shared.permission', 'guard_name' => 'web']);
        $apiPermission = Permission::create(['name' => 'shared.permission', 'guard_name' => 'api']);
        $user = TestUser::create(['name' => 'Test']);

        try {
            $user->givePermissionTo($apiPermission);
            $this->fail('Expected a permission guard mismatch to be rejected.');
        } catch (InvalidArgumentException $exception) {
            $this->assertFalse($user->hasPermissionTo($webPermission));
            $this->assertFalse($user->hasPermissionTo('shared.permission'));
        }
    }

    public function test_permission_object_from_another_guard_cannot_be_assigned_to_a_role(): void
    {
        $webPermission = Permission::create(['name' => 'shared.permission', 'guard_name' => 'web']);
        $apiPermission = Permission::create(['name' => 'shared.permission', 'guard_name' => 'api']);
        $role = Role::create(['name' => 'web-manager', 'guard_name' => 'web']);

        try {
            $role->givePermissionTo($apiPermission);
            $this->fail('Expected a permission guard mismatch to be rejected.');
        } catch (InvalidArgumentException $exception) {
            $this->assertFalse($role->permissions()->whereKey($webPermission->getKey())->exists());
        }
    }

    public function test_has_role_with_a_role_object_checks_the_exact_role_and_guard(): void
    {
        $webRole = Role::create(['name' => 'operator', 'guard_name' => 'web']);
        $apiRole = Role::create(['name' => 'operator', 'guard_name' => 'api']);
        $user = TestUser::create(['name' => 'Test']);
        $user->assignRole($webRole);

        $this->assertTrue($user->hasRole($webRole));
        $this->assertFalse($user->hasRole($apiRole));
    }

    public function test_has_permission_with_a_permission_object_checks_the_exact_permission_and_guard(): void
    {
        $webPermission = Permission::create(['name' => 'records.view', 'guard_name' => 'web']);
        $apiPermission = Permission::create(['name' => 'records.view', 'guard_name' => 'api']);
        $user = TestUser::create(['name' => 'Test']);
        $user->givePermissionTo($webPermission);

        $this->assertTrue($user->hasPermissionTo($webPermission));
        $this->assertFalse($user->hasPermissionTo($apiPermission));
    }

    public function test_removing_role_object_from_a_different_guard_is_rejected(): void
    {
        $webRole = Role::create(['name' => 'web-admin', 'guard_name' => 'web']);
        $apiRole = Role::create(['name' => 'api-admin', 'guard_name' => 'api']);
        $user = TestUser::create(['name' => 'Test']);
        $user->assignRole($webRole);

        try {
            $user->removeRole($apiRole);
            $this->fail('Expected a guard mismatch to be rejected.');
        } catch (AuthorizationException $exception) {
            $this->assertSame('The role guard does not match the user guard.', $exception->getMessage());
        }

        $this->assertTrue($user->hasRole('web-admin'));
    }

    public function test_tenant_role_assignment_rejects_a_different_tenant(): void
    {
        $this->app['config']->set('access-control.tenant_id_resolver', fn () => 42);

        $foreignRole = Role::create([
            'name' => 'foreign-manager',
            'guard_name' => 'web',
            'tenant_id' => 43,
        ]);
        $user = TestUser::create(['name' => 'Test']);

        $this->expectException(AuthorizationException::class);
        $user->assignRole($foreignRole);
    }


    public function test_tenant_scope_upgrade_preserves_existing_direct_permission_rows_as_global(): void
    {
        $this->app['config']->set('access-control.table_prefix', 'legacy_acl_');
        $this->app['config']->set('access-control.tables', [
            'model_has_permissions' => 'model_has_permissions',
        ]);

        $tableName = 'legacy_acl_model_has_permissions';
        $legacyPrimaryName = function (string $table): string {
            $hash = substr(sha1($table), 0, 8);
            $suffix = 'model_primary';
            $maxBaseLength = 63 - strlen($hash) - strlen($suffix) - 2;
            $base = preg_replace('/[^a-zA-Z0-9_]/', '_', $table);

            return substr($base, 0, $maxBaseLength).'_'.$hash.'_'.$suffix;
        };

        $schema = $this->app['db']->connection()->getSchemaBuilder();
        $schema->create($tableName, function ($table) use ($legacyPrimaryName, $tableName): void {
            $table->unsignedBigInteger('permission_id');
            $table->string('model_type');
            $table->unsignedBigInteger('model_id');
            $table->string('effect')->default('allow');
            $table->primary(
                ['permission_id', 'model_type', 'model_id'],
                $legacyPrimaryName($tableName)
            );
        });

        $schema->getConnection()->table($tableName)->insert([
            'permission_id' => 17,
            'model_type' => TestUser::class,
            'model_id' => 29,
            'effect' => 'deny',
        ]);

        $tenantMigration = require __DIR__.'/../../database/migrations/2026_01_02_000001_add_tenant_scope_to_direct_permissions.php';
        $tenantMigration->up();

        $row = $schema->getConnection()->table($tableName)->first();
        $this->assertNotNull($row);
        $this->assertSame(17, (int) $row->permission_id);
        $this->assertSame(TestUser::class, $row->model_type);
        $this->assertSame(29, (int) $row->model_id);
        $this->assertSame('deny', $row->effect);
        $this->assertSame('', $row->tenant_id);

        $indexes = $schema->getIndexes($tableName);
        $primary = collect($indexes)->first(fn (array $index): bool => (bool) ($index['primary'] ?? false));
        $this->assertContains('tenant_id', $primary['columns'] ?? []);

        $tenantMigration->down();
        $restored = $schema->getConnection()->table($tableName)->first();
        $this->assertSame('deny', $restored->effect);
        $this->assertFalse($schema->hasColumn($tableName, 'tenant_id'));
        $schema->drop($tableName);
    }

    public function test_direct_permissions_are_isolated_by_active_tenant(): void
    {
        $tenantId = 'tenant-uuid-a';
        $this->app['config']->set('access-control.tenant_id_resolver', function () use (&$tenantId) {
            return $tenantId;
        });

        Permission::create(['name' => 'tenant.reports.export', 'guard_name' => 'web']);
        $user = TestUser::create(['name' => 'Multi-tenant user']);

        $user->givePermissionTo('tenant.reports.export');
        $this->assertTrue($user->hasPermissionTo('tenant.reports.export'));

        $tenantId = 'tenant-uuid-b';
        $this->assertFalse($user->hasPermissionTo('tenant.reports.export'));
        $user->denyPermissionTo('tenant.reports.export');
        $this->assertFalse($user->hasPermissionTo('tenant.reports.export'));

        $tenantId = 'tenant-uuid-a';
        $this->assertTrue($user->hasPermissionTo('tenant.reports.export'));

        $tenantId = 'tenant-uuid-b';
        $user->revokePermissionTo('tenant.reports.export');
        $tenantId = 'tenant-uuid-a';
        $this->assertTrue($user->hasPermissionTo('tenant.reports.export'));
    }

    public function test_uuid_tenant_roles_are_supported_and_isolated(): void
    {
        $tenantId = 'tenant-uuid-a';
        $this->app['config']->set('access-control.tenant_id_resolver', function () use (&$tenantId) {
            return $tenantId;
        });

        $role = Role::create([
            'name' => 'uuid-tenant-manager',
            'guard_name' => 'web',
            'tenant_id' => $tenantId,
        ]);

        $this->assertSame($tenantId, (string) $role->tenant_id);
        $this->assertSame($tenantId, $role->tenant_scope);
        $this->assertNull(DB::table('itmosoft_roles')->where('id', $role->id)->value('tenant_id'));

        $user = TestUser::create(['name' => 'UUID tenant user']);
        $user->assignRole($role);
        $this->assertTrue($user->hasRole('uuid-tenant-manager'));

        $tenantId = 'tenant-uuid-b';
        $this->assertFalse($user->hasRole('uuid-tenant-manager'));

        $tenantId = 'tenant-uuid-a';
        $this->assertTrue($user->hasRole('uuid-tenant-manager'));
    }

    public function test_tenant_role_is_available_only_in_its_active_tenant_context(): void
    {
        $tenantId = 42;
        $this->app['config']->set('access-control.tenant_id_resolver', fn () => $tenantId);

        $role = Role::create([
            'name' => 'tenant-manager',
            'guard_name' => 'web',
            'tenant_id' => 42,
        ]);
        $user = TestUser::create(['name' => 'Test']);
        $user->assignRole($role);

        $this->assertTrue($user->hasRole('tenant-manager'));

        $this->app['config']->set('access-control.tenant_id_resolver', fn () => 99);
        $this->assertFalse($user->hasRole('tenant-manager'));
    }

    public function test_remove_role_rejects_an_object_outside_the_configured_role_model(): void
    {
        $this->app['config']->set('access-control.models.role', CustomRole::class);
        $baseRole = Role::create(['name' => 'base-admin', 'guard_name' => 'web']);
        $user = TestUser::create(['name' => 'Test']);

        $this->expectException(AuthorizationException::class);
        $user->removeRole($baseRole);
    }

    public function test_has_role_rejects_an_object_outside_the_configured_role_model(): void
    {
        $this->app['config']->set('access-control.models.role', CustomRole::class);
        $baseRole = Role::create(['name' => 'base-admin', 'guard_name' => 'web']);
        $user = TestUser::create(['name' => 'Test']);

        $this->assertFalse($user->hasRole($baseRole));
    }

    public function test_permission_assignment_rejects_an_object_outside_the_configured_permission_model(): void
    {
        $this->app['config']->set('access-control.models.permission', CustomPermission::class);
        $basePermission = Permission::create(['name' => 'base.view', 'guard_name' => 'web']);
        $user = TestUser::create(['name' => 'Test']);

        $this->expectException(InvalidArgumentException::class);
        $user->givePermissionTo($basePermission);
    }

    public function test_has_permission_rejects_an_object_outside_the_configured_permission_model(): void
    {
        $this->app['config']->set('access-control.models.permission', CustomPermission::class);
        $basePermission = Permission::create(['name' => 'base.view', 'guard_name' => 'web']);
        $user = TestUser::create(['name' => 'Test']);

        $this->assertFalse($user->hasPermissionTo($basePermission));
    }


    public function test_global_roles_are_unique_and_same_names_are_allowed_across_tenants(): void
    {
        Role::create(['name' => 'store-admin', 'guard_name' => 'web']);

        try {
            Role::create(['name' => 'store-admin', 'guard_name' => 'web']);
            $this->fail('Expected duplicate global role creation to violate the unique constraint.');
        } catch (QueryException) {
            $this->assertSame(1, DB::table('itmosoft_roles')->count());
        }

        $tenantOne = Role::create(['name' => 'store-admin', 'guard_name' => 'web', 'tenant_id' => 101]);
        $tenantTwo = Role::create(['name' => 'store-admin', 'guard_name' => 'web', 'tenant_id' => 202]);

        $this->assertSame('101', $tenantOne->tenant_scope);
        $this->assertSame('202', $tenantTwo->tenant_scope);
        $this->assertSame(3, Role::where('name', 'store-admin')->count());
    }

    public function test_role_tenant_scope_is_updated_when_tenant_id_changes(): void
    {
        $role = Role::create(['name' => 'tenant-auditor', 'guard_name' => 'web', 'tenant_id' => 101]);
        $role->tenant_id = 202;
        $role->save();

        $this->assertSame('202', $role->fresh()->tenant_scope);
    }

    public function test_direct_permission_upsert_respects_morph_map_and_updates_existing_effect(): void
    {
        Permission::create(['name' => 'billing.refund', 'guard_name' => 'web']);
        $user = TestUser::create(['name' => 'Morph mapped user']);
        Relation::morphMap(['acl-user' => TestUser::class]);

        try {
            $user->denyPermissionTo('billing.refund');
            $user->givePermissionTo('billing.refund');

            $row = DB::table('itmosoft_model_has_permissions')->first();
            $this->assertSame('acl-user', $row->model_type);
            $this->assertSame('allow', $row->effect);
            $this->assertTrue($user->hasPermissionTo('billing.refund'));
        } finally {
            Relation::morphMap([], false);
        }
    }

    public function test_role_permission_relationships_do_not_expose_other_guards(): void
    {
        $webRole = Role::create(['name' => 'web-editor', 'guard_name' => 'web']);
        $apiPermission = Permission::create(['name' => 'api.records.delete', 'guard_name' => 'api']);
        DB::table('itmosoft_role_has_permissions')->insert([
            'role_id' => $webRole->id,
            'permission_id' => $apiPermission->id,
        ]);

        $this->assertFalse($webRole->permissions()->whereKey($apiPermission->id)->exists());
        $this->assertFalse($apiPermission->roles()->whereKey($webRole->id)->exists());
    }

    public function test_role_permission_assignment_requires_a_persisted_role(): void
    {
        Permission::create(['name' => 'catalog.view', 'guard_name' => 'web']);
        $role = new Role(['name' => 'unsaved-role', 'guard_name' => 'web']);

        $this->expectException(\InvalidArgumentException::class);
        $role->givePermissionTo('catalog.view');
    }

    public function test_permission_middleware_returns_unauthorized_for_guests(): void
    {
        Permission::create(['name' => 'settings.view', 'guard_name' => 'web']);
        Route::middleware('permission:settings.view')->get('/guest-access-control-test', fn () => response('ok'));

        $this->get('/guest-access-control-test')->assertUnauthorized();
    }

    public function test_role_uniqueness_upgrade_migration_backfills_legacy_rows_and_rolls_back(): void
    {
        $this->app['config']->set('access-control.table_prefix', 'legacy_roles_');
        $tableName = 'legacy_roles_roles';
        $legacyUniqueName = 'legacy_roles_roles_'.substr(sha1($tableName), 0, 8).'_name_guard_tenant_unique';

        $schema = $this->app['db']->connection()->getSchemaBuilder();
        $schema->create($tableName, function ($table) use ($legacyUniqueName): void {
            $table->bigIncrements('id');
            $table->string('name');
            $table->string('guard_name')->default('web');
            $table->unsignedBigInteger('tenant_id')->nullable();
            $table->timestamps();
            $table->unique(['name', 'guard_name', 'tenant_id'], $legacyUniqueName);
        });
        DB::table($tableName)->insert([
            ['name' => 'global-auditor', 'guard_name' => 'web', 'tenant_id' => null],
            ['name' => 'tenant-auditor', 'guard_name' => 'web', 'tenant_id' => 303],
        ]);

        $migration = require __DIR__.'/../../database/migrations/2026_01_03_000001_enforce_tenant_aware_role_uniqueness.php';
        $migration->up();

        $this->assertSame('', DB::table($tableName)->where('name', 'global-auditor')->value('tenant_scope'));
        $this->assertSame('303', DB::table($tableName)->where('name', 'tenant-auditor')->value('tenant_scope'));
        $this->assertTrue($schema->hasColumn($tableName, 'tenant_scope'));

        $migration->down();
        $this->assertFalse($schema->hasColumn($tableName, 'tenant_scope'));
        $schema->drop($tableName);
    }


    public function test_assignment_mutators_reject_an_unsaved_subject_model(): void
    {
        Role::create(['name' => 'editor', 'guard_name' => 'web']);
        Permission::create(['name' => 'catalog.view', 'guard_name' => 'web']);
        $unsavedUser = new TestUser(['name' => 'Unsaved']);

        $this->expectException(\LogicException::class);
        $unsavedUser->givePermissionTo('catalog.view');
    }

    public function test_role_uniqueness_upgrade_reports_existing_duplicate_global_roles(): void
    {
        $this->app['config']->set('access-control.table_prefix', 'duplicate_roles_');
        $tableName = 'duplicate_roles_roles';
        $legacyUniqueName = 'duplicate_roles_roles_'.substr(sha1($tableName), 0, 8).'_name_guard_tenant_unique';

        $schema = $this->app['db']->connection()->getSchemaBuilder();
        $schema->create($tableName, function ($table) use ($legacyUniqueName): void {
            $table->bigIncrements('id');
            $table->string('name');
            $table->string('guard_name')->default('web');
            $table->unsignedBigInteger('tenant_id')->nullable();
            $table->timestamps();
            $table->unique(['name', 'guard_name', 'tenant_id'], $legacyUniqueName);
        });
        DB::table($tableName)->insert([
            ['name' => 'duplicate-global', 'guard_name' => 'web', 'tenant_id' => null],
            ['name' => 'duplicate-global', 'guard_name' => 'web', 'tenant_id' => null],
        ]);

        $migration = require __DIR__.'/../../database/migrations/2026_01_03_000001_enforce_tenant_aware_role_uniqueness.php';
        try {
            $migration->up();
            $this->fail('Expected migration to detect duplicate global roles.');
        } catch (\RuntimeException $exception) {
            $this->assertStringContainsString('duplicate role', $exception->getMessage());
        }

        DB::table($tableName)->where('id', 2)->delete();
        $migration->up();
        $this->assertTrue($schema->hasColumn($tableName, 'tenant_scope'));
        $migration->down();
        $schema->drop($tableName);
    }


    public function test_role_permission_pivot_has_a_role_lookup_index_and_migration_rolls_back(): void
    {
        $tableName = 'itmosoft_role_has_permissions';
        $migration = require __DIR__.'/../../database/migrations/2026_01_04_000001_add_role_permission_lookup_index.php';
        $schema = $this->app['db']->connection()->getSchemaBuilder();

        $indexes = $schema->getIndexes($tableName);
        $this->assertTrue(collect($indexes)->contains(fn (array $index): bool => ($index['columns'] ?? []) === ['role_id']));

        $migration->down();
        $indexes = $schema->getIndexes($tableName);
        $this->assertFalse(collect($indexes)->contains(fn (array $index): bool => ($index['name'] ?? null) === $this->rolePermissionLookupIndexName($tableName)));

        $migration->up();
        $indexes = $schema->getIndexes($tableName);
        $this->assertTrue(collect($indexes)->contains(fn (array $index): bool => ($index['columns'] ?? []) === ['role_id']));
    }

    public function test_assignment_mutators_are_idempotent_and_direct_effect_changes_are_immediate(): void
    {
        $permission = Permission::create(['name' => 'inventory.adjust', 'guard_name' => 'web']);
        $role = Role::create(['name' => 'inventory-manager', 'guard_name' => 'web']);
        $user = TestUser::create(['name' => 'Inventory manager']);

        $role->givePermissionTo($permission, $permission);
        $role->givePermissionTo($permission);
        $user->assignRole($role, $role);
        $user->assignRole($role);

        $this->assertSame(1, DB::table('itmosoft_role_has_permissions')->count());
        $this->assertSame(1, DB::table('itmosoft_model_has_roles')->count());
        $this->assertTrue($user->hasPermissionTo('inventory.adjust'));

        $user->denyPermissionTo('inventory.adjust');
        $this->assertFalse($user->hasPermissionTo('inventory.adjust'));

        $user->givePermissionTo('inventory.adjust');
        $this->assertTrue($user->hasPermissionTo('inventory.adjust'));

        $user->revokePermissionTo('inventory.adjust');
        $this->assertTrue($user->hasPermissionTo('inventory.adjust'), 'Removing the direct override should reveal the role grant immediately.');
    }

    public function test_role_permission_assignment_is_idempotent_when_repeated(): void
    {
        $permission = Permission::create(['name' => 'catalog.manage', 'guard_name' => 'web']);
        $role = Role::create(['name' => 'catalog-manager', 'guard_name' => 'web']);

        $role->givePermissionTo($permission);
        $role->givePermissionTo($permission);

        $this->assertSame(1, DB::table('itmosoft_role_has_permissions')->count());
        $this->assertTrue($role->permissions()->whereKey($permission->getKey())->exists());
    }

    private function rolePermissionLookupIndexName(string $table): string
    {
        $hash = substr(sha1($table), 0, 8);
        $suffix = 'role_lookup_index';
        $maxBaseLength = 63 - strlen($hash) - strlen($suffix) - 2;
        $base = preg_replace('/[^a-zA-Z0-9_]/', '_', $table);

        return substr($base, 0, $maxBaseLength).'_'.$hash.'_'.$suffix;
    }

    public function test_role_and_permission_models_apply_the_configured_default_guard(): void
    {
        $this->app['config']->set('access-control.default_guard', 'api');
        $permission = Permission::create(['name' => 'api.dashboard.view']);
        $role = Role::create(['name' => 'api-dashboard-manager']);
        $role->givePermissionTo($permission);

        $this->assertSame('api', $permission->guard_name);
        $this->assertSame('api', $role->guard_name);
        $this->assertTrue($role->permissions()->whereKey($permission->getKey())->exists());
    }

}
