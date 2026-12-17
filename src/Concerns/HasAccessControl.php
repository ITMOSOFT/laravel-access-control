<?php

namespace ItmoSoft\AccessControl\Concerns;

use Illuminate\Database\Eloquent\Relations\MorphToMany;
use ItmoSoft\AccessControl\AccessControlManager;
use ItmoSoft\AccessControl\Models\Permission;
use ItmoSoft\AccessControl\Models\Role;
use LogicException;

trait HasAccessControl
{
    public function roles(): MorphToMany
    {
        $relation = $this->morphToMany(config('access-control.models.role'), 'model', config('access-control.table_prefix', 'itmosoft_').(config('access-control.tables.model_has_roles', 'model_has_roles')), config('access-control.column_names.model_morph_key', 'model_id'), config('access-control.column_names.role_pivot_key', 'role_id'));
        $resolver = config('access-control.tenant_id_resolver');
        $tenantId = is_callable($resolver) ? $resolver() : null;
        $roleModel = config('access-control.models.role', Role::class);
        $roleTable = (new $roleModel())->getTable();
        $tenantScope = $tenantId === null || $tenantId === '' ? '' : (string) $tenantId;

        return $relation->where(fn ($query) => $tenantScope === ''
            ? $query->where($roleTable.'.tenant_scope', '')
            : $query->where($roleTable.'.tenant_scope', '')
                ->orWhere($roleTable.'.tenant_scope', $tenantScope));
    }

    public function permissions(): MorphToMany
    {
        $tenantId = $this->currentAccessControlTenantId();

        return $this->morphToMany(config('access-control.models.permission'), 'model', config('access-control.table_prefix', 'itmosoft_').(config('access-control.tables.model_has_permissions', 'model_has_permissions')), config('access-control.column_names.model_morph_key', 'model_id'), config('access-control.column_names.permission_pivot_key', 'permission_id'))
            ->withPivot('effect', 'tenant_id')
            ->wherePivot('tenant_id', $tenantId === null ? '' : (string) $tenantId);
    }

    public function getDefaultGuardName(): string
    {
        // Eloquent attributes are stored in the model's attribute bag, not
        // necessarily declared as PHP properties.
        $guardName = $this->getAttribute('guard_name');

        return is_string($guardName) && $guardName !== ''
            ? $guardName
            : config('access-control.default_guard', 'web');
    }

    public function assignRole(...$roles): static
    {
        $this->assertPersistedAccessControlSubject();
        $ids = collect($roles)->flatten()->map(function ($role) {
            if ($role instanceof Role) {
                $roleModel = config('access-control.models.role', Role::class);
                $authorizationException = \Illuminate\Auth\Access\AuthorizationException::class;

                if (! $role instanceof $roleModel || ! $role->exists || $role->getKey() === null) {
                    throw new $authorizationException('The supplied role must be a persisted instance of the configured role model.');
                }

                if ((string) $role->guard_name !== (string) $this->getDefaultGuardName()) {
                    throw new $authorizationException('The role guard does not match the user guard.');
                }

                $tenantId = $this->currentAccessControlTenantId();
                // Database defaults are not necessarily hydrated on a newly
                // created Eloquent model. Treat null and empty tenant_scope as
                // the same global-role value.
                $roleTenantScope = (string) ($role->tenant_scope ?? '');
                $activeTenantScope = (string) ($tenantId ?? '');

                if ($roleTenantScope !== '' && $roleTenantScope !== $activeTenantScope) {
                    throw new $authorizationException('The role does not belong to the active tenant.');
                }

                // Confirm the exact object still represents a row in the configured
                // role table and is available in the active tenant context.
                $exists = $roleModel::query()
                    ->whereKey($role->getKey())
                    ->where('guard_name', $this->getDefaultGuardName())
                    ->availableForTenant($tenantId)
                    ->exists();

                if (! $exists) {
                    throw new $authorizationException('The supplied role does not exist in the configured role store.');
                }

                return $role->getKey();
            }
            $roleModel = config('access-control.models.role', Role::class);
            $model = $roleModel::query()->availableForTenant($this->currentAccessControlTenantId())->where('name', (string) $role)->where('guard_name', $this->getDefaultGuardName())->firstOrFail();
            return $model->getKey();
        })->unique()->all();
        if ($ids !== []) {
            $prefix = config('access-control.table_prefix', 'itmosoft_');
            $tables = config('access-control.tables', []);
            $columns = config('access-control.column_names', []);
            $table = $prefix.($tables['model_has_roles'] ?? 'model_has_roles');
            $roleKey = $columns['role_pivot_key'] ?? 'role_id';
            $morphKey = $columns['model_morph_key'] ?? 'model_id';
            $rows = array_map(fn ($id) => [
                $roleKey => $id,
                'model_type' => $this->getMorphClass(),
                $morphKey => $this->getKey(),
            ], $ids);

            // INSERT IGNORE / ON CONFLICT DO NOTHING makes repeated and
            // concurrent role assignment idempotent across supported drivers.
            $this->getConnection()->table($table)->insertOrIgnore($rows);
        }
        app(AccessControlManager::class)->forgetCachedPermissions();
        return $this;
    }

    public function syncRoles(...$roles): static
    {
        $this->assertPersistedAccessControlSubject();
        // Keep the existing assignments if resolving any requested role fails.
        // The relation sync and subsequent assignment must be atomic.
        $this->getConnection()->transaction(function () use ($roles): void {
            // Serialize concurrent sync operations for this subject on engines
            // that support row locks. SQLite safely treats lockForUpdate as a no-op.
            $this->newQuery()->whereKey($this->getKey())->lockForUpdate()->firstOrFail();

            // The relationship is tenant-scoped. Detach only roles visible in
            // the current tenant context so assignments belonging to other
            // tenants are not removed by a broad pivot-table sync operation.
            $currentRoleIds = $this->roles()->get()->modelKeys();

            if ($currentRoleIds !== []) {
                $this->roles()->detach($currentRoleIds);
            }

            $this->assignRole(...$roles);
        });

        return $this;
    }

    public function removeRole(...$roles): static
    {
        $this->assertPersistedAccessControlSubject();
        $ids = collect($roles)->flatten()->map(function ($role) {
            if ($role instanceof Role) {
                $roleModel = config('access-control.models.role', Role::class);

                if (! $role instanceof $roleModel || ! $role->exists || $role->getKey() === null) {
                    throw new \Illuminate\Auth\Access\AuthorizationException('The supplied role must be a persisted instance of the configured role model.');
                }

                if ((string) $role->guard_name !== (string) $this->getDefaultGuardName()) {
                    throw new \Illuminate\Auth\Access\AuthorizationException('The role guard does not match the user guard.');
                }

                $tenantId = $this->currentAccessControlTenantId();
                $roleTenantScope = (string) ($role->tenant_scope ?? '');
                $activeTenantScope = (string) ($tenantId ?? '');

                if ($roleTenantScope !== '' && $roleTenantScope !== $activeTenantScope) {
                    return null;
                }

                return $role->getKey();
            }
            $roleModel = config('access-control.models.role', Role::class);
            return $roleModel::query()->availableForTenant($this->currentAccessControlTenantId())->where('name', (string) $role)->where('guard_name', $this->getDefaultGuardName())->value('id');
        })->filter()->all();
        $this->roles()->detach($ids);
        app(AccessControlManager::class)->forgetCachedPermissions();
        return $this;
    }

    public function hasRole(string|Role $role): bool
    {
        $roles = $this->roles()->where('guard_name', $this->getDefaultGuardName());

        if ($role instanceof Role) {
            $roleModel = config('access-control.models.role', Role::class);

            if (! $role instanceof $roleModel || (string) $role->guard_name !== (string) $this->getDefaultGuardName() || ! $role->exists) {
                return false;
            }

            // Object checks must identify the exact role, not another role with
            // the same name that happens to belong to the user's guard/tenant.
            return $roles->whereKey($role->getKey())->exists();
        }

        return $roles->where('name', $role)->exists();
    }

    public function hasAnyRole(...$roles): bool
    {
        return collect($roles)->flatten()->contains(fn ($role) => $this->hasRole($role instanceof Role ? $role : (string) $role));
    }

    public function givePermissionTo(...$permissions): static
    {
        $this->assertPersistedAccessControlSubject();
        $ids = app(AccessControlManager::class)->permissionIds($permissions, $this->getDefaultGuardName());
        $this->getConnection()->transaction(function () use ($ids): void {
            foreach ($ids as $id) {
                $this->setDirectPermissionEffect($id, 'allow');
            }
        });
        app(AccessControlManager::class)->forgetCachedPermissions();
        return $this;
    }

    public function denyPermissionTo(...$permissions): static
    {
        $this->assertPersistedAccessControlSubject();
        $ids = app(AccessControlManager::class)->permissionIds($permissions, $this->getDefaultGuardName());
        $this->getConnection()->transaction(function () use ($ids): void {
            foreach ($ids as $id) {
                $this->setDirectPermissionEffect($id, 'deny');
            }
        });
        app(AccessControlManager::class)->forgetCachedPermissions();
        return $this;
    }

    public function revokePermissionTo(...$permissions): static
    {
        $this->assertPersistedAccessControlSubject();
        $ids = app(AccessControlManager::class)->permissionIds($permissions, $this->getDefaultGuardName());
        $this->getConnection()->transaction(fn () => $this->permissions()->detach($ids));
        app(AccessControlManager::class)->forgetCachedPermissions();
        return $this;
    }

    public function hasPermissionTo(string|Permission $permission): bool
    {
        $guard = $this->getDefaultGuardName();
        $permissionId = null;
        $name = $permission;

        if ($permission instanceof Permission) {
            $permissionModel = config('access-control.models.permission', Permission::class);

            if (! $permission instanceof $permissionModel || (string) $permission->guard_name !== (string) $guard || ! $permission->exists) {
                return false;
            }

            $permissionId = $permission->getKey();
        }

        $directQuery = $this->permissions()->where('guard_name', $guard);
        $direct = $permissionId !== null
            ? $directQuery->whereKey($permissionId)->first()
            : $directQuery->where('name', $name)->first();

        if ($direct && $direct->pivot->effect === 'deny') return false;
        if ($direct && $direct->pivot->effect === 'allow') return true;

        return $this->roles()->where('guard_name', $guard)->whereHas('permissions', function ($query) use ($permissionId, $name, $guard): void {
            $query->where('guard_name', $guard);
            $permissionId !== null
                ? $query->whereKey($permissionId)
                : $query->where('name', $name);
        })->exists();
    }

    public function hasAnyPermission(...$permissions): bool
    {
        return collect($permissions)->flatten()->contains(fn ($permission) => $this->hasPermissionTo($permission instanceof Permission ? $permission : (string) $permission));
    }

    public function hasAllPermissions(...$permissions): bool
    {
        return collect($permissions)->flatten()->every(fn ($permission) => $this->hasPermissionTo($permission instanceof Permission ? $permission : (string) $permission));
    }
    protected function setDirectPermissionEffect(int|string $permissionId, string $effect): void
    {
        // Use the pivot's composite primary key as the upsert conflict target.
        // This avoids the read-then-insert race that could otherwise produce a
        // duplicate-key exception when concurrent requests grant the same access.
        $prefix = config('access-control.table_prefix', 'itmosoft_');
        $tables = config('access-control.tables', []);
        $columns = config('access-control.column_names', []);
        $table = $prefix.($tables['model_has_permissions'] ?? 'model_has_permissions');
        $permissionKey = $columns['permission_pivot_key'] ?? 'permission_id';
        $morphKey = $columns['model_morph_key'] ?? 'model_id';
        $tenantId = $this->currentAccessControlTenantId();
        $unique = [
            $permissionKey => $permissionId,
            'model_type' => $this->getMorphClass(),
            $morphKey => $this->getKey(),
            'tenant_id' => $tenantId === null ? '' : (string) $tenantId,
        ];

        $this->getConnection()->table($table)->upsert(
            [array_merge($unique, ['effect' => $effect])],
            array_keys($unique),
            ['effect']
        );
    }


    protected function assertPersistedAccessControlSubject(): void
    {
        if (! $this->exists || $this->getKey() === null) {
            throw new LogicException('Access-control assignments require a persisted model.');
        }
    }

    protected function currentAccessControlTenantId(): int|string|null
    {
        $resolver = config('access-control.tenant_id_resolver');
        return is_callable($resolver) ? $resolver() : null;
    }
}
