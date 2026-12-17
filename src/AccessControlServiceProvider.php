<?php

namespace ItmoSoft\AccessControl;

use Illuminate\Support\Facades\Gate;
use Illuminate\Support\ServiceProvider;
use ItmoSoft\AccessControl\Http\Middleware\PermissionMiddleware;
use ItmoSoft\AccessControl\Http\Middleware\RoleMiddleware;
use ItmoSoft\AccessControl\Http\Middleware\RoleOrPermissionMiddleware;

class AccessControlServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/access-control.php', 'access-control');
    }

    public function boot(): void
    {
        $this->loadMigrationsFrom(__DIR__.'/../database/migrations');
        $this->publishes([__DIR__.'/../config/access-control.php' => config_path('access-control.php')], 'itmosoft-access-control-config');
        $router = $this->app['router'];
        $router->aliasMiddleware('permission', PermissionMiddleware::class);
        $router->aliasMiddleware('role', RoleMiddleware::class);
        $router->aliasMiddleware('role_or_permission', RoleOrPermissionMiddleware::class);

        if (config('access-control.register_gate_check', true)) {
            Gate::before(function ($user, string $ability) {
                $permissionClass = config('access-control.models.permission');
                if (!$permissionClass::query()->where('name', $ability)->where('guard_name', method_exists($user, 'getDefaultGuardName') ? $user->getDefaultGuardName() : config('access-control.default_guard'))->exists()) {
                    return null;
                }
                return method_exists($user, 'hasPermissionTo') ? $user->hasPermissionTo($ability) : null;
            });
        }
    }
}
