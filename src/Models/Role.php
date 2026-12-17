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
        if ($this->getAttribute('guard_name') === null || $this->getAttribute('guard_name') === '') {
            $this->setAttribute('guard_name', config('access-control.default_guard', 'web'));
        }
    }

    protected function setTenantIdAttribute($value): void
    {
        $this->attributes['tenant_id'] = $value;
        $this->attributes['tenant_scope'] = $value === null || $value === '' ? '' : (string) $value;
    }

    protected static function booted(): void
    {
        static::saving(function (self $role): void {
            $tenantId = $role->getAttribute('tenant_id');
            $role->setAttribute('tenant_scope', $tenantId === null || $tenantId === '' ? '' : (string) $tenantId);
        });
    }

    protected $casts = ['is_system' => 'boolean'];

    public function permissions(): BelongsToMany
    {
        $permissionModel = config('access-control.models.permission');
        $relatedTable = (new $permissionModel())->getTable();

        $guardName = $this->getAttribute('guard_name') ?: config('access-control.default_guard', 'web');

        $relation = $this->belongsToMany(
            $permissionModel,
            config('access-control.table_prefix', 'itmosoft_').(config('access-control.tables.role_has_permissions', 'role_has_permissions')),
            config('access-control.column_names.role_pivot_key', 'role_id'),
            config('access-control.column_names.permission_pivot_key', 'permission_id')
        );

        // A persisted Role instance has its actual guard available. During
        // whereHas('permissions'), Laravel creates a temporary, unpersisted
        // Role instance whose constructor may apply the default guard (web).
        // Do not bake that temporary value into the relationship existence
        // query; callers such as hasPermissionTo() constrain the related query
        // using the outer role/user guard explicitly.
        if ($this->exists && $this->getKey() !== null) {
            $relation->where($relatedTable.'.guard_name', $guardName);
        }

        return $relation;
    }

    public function scopeAvailableForTenant($query, $tenantId = null)
    {
        return $tenantId === null ? $query->whereNull('tenant_id') : $query->where(fn ($q) => $q->whereNull('tenant_id')->orWhere('tenant_id', $tenantId));
    }

    public function givePermissionTo(...$permissions): static
    {
        $ids = app(AccessControlManager::class)->permissionIds($permissions, $this->guard_name);
        if (! $this->exists || $this->getKey() === null) {
            throw new \InvalidArgumentException('Permissions can only be assigned to a persisted role.');
        }

        $this->getConnection()->transaction(function () use ($ids): void {
            if ($ids === []) {
                return;
            }

            $prefix = config('access-control.table_prefix', 'itmosoft_');
            $tables = config('access-control.tables', []);
            $columns = config('access-control.column_names', []);
            $table = $prefix.($tables['role_has_permissions'] ?? 'role_has_permissions');
            $roleKey = $columns['role_pivot_key'] ?? 'role_id';
            $permissionKey = $columns['permission_pivot_key'] ?? 'permission_id';
            $rows = array_map(fn ($id) => [
                $roleKey => $this->getKey(),
                $permissionKey => $id,
            ], $ids);

            // Idempotent under concurrent grants; the pivot primary key is the
            // conflict target on SQLite/PostgreSQL and is enforced by MySQL.
            $this->getConnection()->table($table)->insertOrIgnore($rows);
        });
        app(AccessControlManager::class)->forgetCachedPermissions();
        return $this;
    }

    public function revokePermissionTo(...$permissions): static
    {
        $ids = app(AccessControlManager::class)->permissionIds($permissions, $this->guard_name);
        if (! $this->exists || $this->getKey() === null) {
            throw new \InvalidArgumentException('Permissions can only be revoked from a persisted role.');
        }

        $this->getConnection()->transaction(fn () => $this->permissions()->detach($ids));
        app(AccessControlManager::class)->forgetCachedPermissions();
        return $this;
    }
}
