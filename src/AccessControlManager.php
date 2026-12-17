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
        $guard ??= config('access-control.default_guard', 'web');
        $resolvedIds = [];
        $names = collect();

        foreach (collect($permissions)->flatten() as $permission) {
            if ($permission instanceof Permission) {
                if (! $permission instanceof $permissionModel) {
                    throw new InvalidArgumentException('The supplied permission must be an instance of the configured permission model.');
                }

                if ((string) $permission->guard_name !== (string) $guard) {
                    throw new InvalidArgumentException('The permission guard does not match the target guard.');
                }

                // Object arguments identify a specific persisted permission. Do
                // not silently resolve a same-named permission from another row.
                $exists = $permissionModel::query()
                    ->whereKey($permission->getKey())
                    ->where('guard_name', $guard)
                    ->exists();

                if (! $permission->exists || ! $exists) {
                    throw new InvalidArgumentException('The supplied permission does not exist for the target guard.');
                }

                $resolvedIds[] = $permission->getKey();
                continue;
            }

            $name = (string) $permission;
            if ($name !== '') {
                $names->push($name);
            }
        }

        $names = $names->unique()->values();
        if ($names->isNotEmpty()) {
            $ids = $permissionModel::query()
                ->where('guard_name', $guard)
                ->whereIn('name', $names)
                ->pluck('id', 'name');
            $missing = $names->diff($ids->keys());

            if ($missing->isNotEmpty()) {
                throw new InvalidArgumentException('Unknown permission(s): '.$missing->implode(', '));
            }

            $resolvedIds = array_merge($resolvedIds, $ids->values()->all());
        }

        return array_values(array_unique($resolvedIds));
    }

    public function forgetCachedPermissions(): void
    {
        // Reserved extension point; authorization results are not cached in this release.
    }

}
