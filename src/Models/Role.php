<?php

namespace ItmoSoft\AccessControl\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;
use ItmoSoft\AccessControl\AccessControlManager;

class Role extends Model
{
    protected $guarded = [];

    public function __construct(array $attributes = [])
    {
        parent::__construct($attributes);

        $prefix = config('access-control.table_prefix', 'itmosoft_');
        $tables = config('access-control.tables', []);
        $this->setTable($prefix.($tables['roles'] ?? 'roles'));
    }

    protected $casts = ['is_system' => 'boolean'];

    public function permissions(): BelongsToMany
    {
        return $this->belongsToMany(
            config('access-control.models.permission'),
            config('access-control.table_prefix').config('access-control.tables.role_has_permissions'),
            config('access-control.column_names.role_pivot_key', 'role_id'),
            config('access-control.column_names.permission_pivot_key', 'permission_id')
        );
    }

    public function scopeAvailableForTenant($query, $tenantId = null)
    {
        return $tenantId === null ? $query->whereNull('tenant_id') : $query->where(fn ($q) => $q->whereNull('tenant_id')->orWhere('tenant_id', $tenantId));
    }

    public function givePermissionTo(...$permissions): static
    {
        $ids = app(AccessControlManager::class)->permissionIds($permissions, $this->guard_name);
        $this->permissions()->syncWithoutDetaching($ids);
        app(AccessControlManager::class)->forgetCachedPermissions();
        return $this;
    }

    public function revokePermissionTo(...$permissions): static
    {
        $ids = app(AccessControlManager::class)->permissionIds($permissions, $this->guard_name);
        $this->permissions()->detach($ids);
        app(AccessControlManager::class)->forgetCachedPermissions();
        return $this;
    }
}
