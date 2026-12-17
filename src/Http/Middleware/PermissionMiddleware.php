<?php

namespace ItmoSoft\AccessControl\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;

class PermissionMiddleware
{
    public function handle(Request $request, Closure $next, ...$permissions)
    {
        $user = $request->user();
        abort_unless($user, 401);
        foreach ($permissions as $permission) {
            if (method_exists($user, 'hasPermissionTo') && $user->hasPermissionTo($permission)) return $next($request);
        }
        throw new AccessDeniedHttpException('You do not have permission to perform this action.');
    }
}
