<?php

namespace ItmoSoft\AccessControl\Concerns;

use Illuminate\Database\Eloquent\Relations\MorphToMany;
use ItmoSoft\AccessControl\AccessControlManager;
use ItmoSoft\AccessControl\Models\Permission;
use ItmoSoft\AccessControl\Models\Role;

trait HasAccessControl
{
    public function roles(): MorphToMany
    {
        $relation = $this->morphToMany(config('access-control.models.role'), 'model', config('access-control.table_prefix').config('access-control.tables.model_has_roles'), config('access-control.column_names.model_morph_key', 'model_id'), config('access-control.column_names.role_pivot_key', 'role_id'));
        $resolver = config('access-control.tenant_id_resolver');
        $tenantId = is_callable($resolver) ? $resolver() : null;
        return $relation->where(fn ($query) => $tenantId === null
            ? $query->whereNull('tenant_id')
            : $query->whereNull('tenant_id')->orWhere('tenant_id', $tenantId));
    }

    public function permissions(): MorphToMany
    {
        $tenantId = $this->currentAccessControlTenantId();

        return $this->morphToMany(config('access-control.models.permission'), 'model', config('access-control.table_prefix').config('access-control.tables.model_has_permissions'), config('access-control.column_names.model_morph_key', 'model_id'), config('access-control.column_names.permission_pivot_key', 'permission_id'))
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
        $ids = collect($roles)->flatten()->map(function ($role) {
            if ($role instanceof Role) {
                if ((string) $role->guard_name !== (string) $this->getDefaultGuardName()) {
                    throw new \Illuminate\Auth\Access\AuthorizationException('The role guard does not match the user guard.');
                }

                $tenantId = $this->currentAccessControlTenantId();
                if ($role->tenant_id !== null && (string) $role->tenant_id !== (string) $tenantId) {
                    throw new \Illuminate\Auth\Access\AuthorizationException('The role does not belong to the active tenant.');
                }

                return $role->getKey();
            }
            $roleModel = config('access-control.models.role', Role::class);
            $model = $roleModel::query()->availableForTenant($this->currentAccessControlTenantId())->where('name', (string) $role)->where('guard_name', $this->getDefaultGuardName())->firstOrFail();
            return $model->getKey();
        })->unique()->all();
        $this->roles()->syncWithoutDetaching($ids);
        app(AccessControlManager::class)->forgetCachedPermissions();
        return $this;
    }

    public function syncRoles(...$roles): static
    {
        // Keep the existing assignments if resolving any requested role fails.
        // The relation sync and subsequent assignment must be atomic.
        $this->getConnection()->transaction(function () use ($roles): void {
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
        $ids = collect($roles)->flatten()->map(function ($role) {
            if ($role instanceof Role) {
                if ((string) $role->guard_name !== (string) $this->getDefaultGuardName()) {
                    throw new \Illuminate\Auth\Access\AuthorizationException('The role guard does not match the user guard.');
                }

                $tenantId = $this->currentAccessControlTenantId();
                if ($role->tenant_id !== null && (string) $role->tenant_id !== (string) $tenantId) {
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
        $name = $role instanceof Role ? $role->name : $role;
        return $this->roles()->where('name', $name)->where('guard_name', $this->getDefaultGuardName())->exists();
    }

    public function hasAnyRole(...$roles): bool
    {
        return collect($roles)->flatten()->contains(fn ($role) => $this->hasRole($role instanceof Role ? $role : (string) $role));
    }

    public function givePermissionTo(...$permissions): static
    {
        $ids = app(AccessControlManager::class)->permissionIds($permissions, $this->getDefaultGuardName());
        foreach ($ids as $id) $this->setDirectPermissionEffect($id, 'allow');
        app(AccessControlManager::class)->forgetCachedPermissions();
        return $this;
    }

    public function denyPermissionTo(...$permissions): static
    {
        $ids = app(AccessControlManager::class)->permissionIds($permissions, $this->getDefaultGuardName());
        foreach ($ids as $id) $this->setDirectPermissionEffect($id, 'deny');
        app(AccessControlManager::class)->forgetCachedPermissions();
        return $this;
    }

    public function revokePermissionTo(...$permissions): static
    {
        $ids = app(AccessControlManager::class)->permissionIds($permissions, $this->getDefaultGuardName());
        $this->permissions()->detach($ids);
        app(AccessControlManager::class)->forgetCachedPermissions();
        return $this;
    }

    public function hasPermissionTo(string|Permission $permission): bool
    {
        $name = $permission instanceof Permission ? $permission->name : $permission;
        $guard = $this->getDefaultGuardName();
        $direct = $this->permissions()->where('name', $name)->where('guard_name', $guard)->first();
        if ($direct && $direct->pivot->effect === 'deny') return false;
        if ($direct && $direct->pivot->effect === 'allow') return true;
        return $this->roles()->where('guard_name', $guard)->whereHas('permissions', fn ($q) => $q->where('name', $name)->where('guard_name', $guard))->exists();
    }

    public function hasAnyPermission(...$permissions): bool
    {
        return collect($permissions)->flatten()->contains(fn ($permission) => $this->hasPermissionTo($permission instanceof Permission ? $permission : (string) $permission));
    }

    public function hasAllPermissions(...$permissions): bool
    {
        return collect($permissions)->flatten()->every(fn ($permission) => $this->hasPermissionTo($permission instanceof Permission ? $permission : (string) $permission));
    }
    protected function setDirectPermissionEffect(int $permissionId, string $effect): void
    {
        if ($this->permissions()->whereKey($permissionId)->exists()) {
            $this->permissions()->updateExistingPivot($permissionId, ['effect' => $effect]);
            return;
        }
        $tenantId = $this->currentAccessControlTenantId();
        $this->permissions()->attach($permissionId, [
            'effect' => $effect,
            'tenant_id' => $tenantId === null ? '' : (string) $tenantId,
        ]);
    }

    protected function currentAccessControlTenantId(): int|string|null
    {
        $resolver = config('access-control.tenant_id_resolver');
        return is_callable($resolver) ? $resolver() : null;
    }
}
