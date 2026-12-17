<?php

namespace ItmoSoft\AccessControl\Tests\Feature;

use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Support\Facades\Gate;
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

        $this->app['db']->connection()->getSchemaBuilder()->create('users', function ($table) {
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
        foreach ([
            'qa_acl_user_roles',
            'qa_acl_user_permissions',
            'qa_acl_user_role_assignments',
            'qa_acl_user_permission_assignments',
            'qa_acl_role_permission_assignments',
        ] as $table) {
            $this->assertTrue($schema->hasTable($table), "Expected {$table} to be recreated.");
        }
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
        $this->assertTrue($user->hasPermissionTo('api.orders.view'));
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
}
