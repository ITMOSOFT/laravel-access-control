<?php

namespace ItmoSoft\AccessControl;

use InvalidArgumentException;
use ItmoSoft\AccessControl\Models\Permission;

class AccessControlManager
{
    public function guardName($model = null): string
    {
        return $model && method_exists($model, 'getDefaultGuardName') ? $model->getDefaultGuardName() : config('access-control.default_guard', 'web');
    }

    public function permissionIds(array $permissions, ?string $guard = null): array
    {
        $permissionModel = config('access-control.models.permission', Permission::class);
        $names = collect($permissions)->flatten()->map(fn ($p) => $p instanceof Permission ? $p->name : (string) $p)->filter()->unique();
        $ids = $permissionModel::query()->where('guard_name', $guard ?: config('access-control.default_guard', 'web'))->whereIn('name', $names)->pluck('id', 'name');
        $missing = $names->diff($ids->keys());
        if ($missing->isNotEmpty()) throw new InvalidArgumentException('Unknown permission(s): '.$missing->implode(', '));
        return $ids->values()->all();
    }

    public function forgetCachedPermissions(): void
    {
        // Reserved extension point; authorization results are not cached in this release.
    }

}
