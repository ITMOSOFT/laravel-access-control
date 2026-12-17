<?php

namespace ItmoSoft\AccessControl\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsToMany;

class Permission extends Model
{
    protected $guarded = [];

    public function __construct(array $attributes = [])
    {
        parent::__construct($attributes);

        $prefix = config('access-control.table_prefix', 'itmosoft_');
        $tables = config('access-control.tables', []);
        $this->setTable($prefix.($tables['permissions'] ?? 'permissions'));
        if ($this->getAttribute('guard_name') === null || $this->getAttribute('guard_name') === '') {
            $this->setAttribute('guard_name', config('access-control.default_guard', 'web'));
        }
    }

    public $timestamps = true;

    public function roles(): BelongsToMany
    {
        $pivot = config('access-control.table_prefix', 'itmosoft_').(config('access-control.tables.role_has_permissions', 'role_has_permissions'));
        $roleModel = config('access-control.models.role');
        $relatedTable = (new $roleModel())->getTable();

        $guardName = $this->getAttribute('guard_name') ?: config('access-control.default_guard', 'web');

        $relation = $this->belongsToMany(
            $roleModel,
            $pivot,
            config('access-control.column_names.permission_pivot_key', 'permission_id'),
            config('access-control.column_names.role_pivot_key', 'role_id')
        );

        // Laravel creates a fresh related model when compiling whereHas('roles').
        // Its constructor's default guard is not necessarily the guard of the
        // persisted Permission being queried. Apply instance-specific filtering
        // only when this relationship owner is a persisted model.
        if ($this->exists && $this->getKey() !== null) {
            $relation->where($relatedTable.'.guard_name', $guardName);
        }

        return $relation;
    }

    public function scopeForGuard($query, ?string $guard = null)
    {
        return $query->where('guard_name', $guard ?: config('access-control.default_guard', 'web'));
    }
}
