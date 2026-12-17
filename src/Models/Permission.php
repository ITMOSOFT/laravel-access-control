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
    }

    public $timestamps = true;

    public function roles(): BelongsToMany
    {
        $pivot = config('access-control.table_prefix').config('access-control.tables.role_has_permissions');
        return $this->belongsToMany(
            config('access-control.models.role'),
            $pivot,
            config('access-control.column_names.permission_pivot_key', 'permission_id'),
            config('access-control.column_names.role_pivot_key', 'role_id')
        );
    }

    public function scopeForGuard($query, ?string $guard = null)
    {
        return $query->where('guard_name', $guard ?: config('access-control.default_guard', 'web'));
    }
}
