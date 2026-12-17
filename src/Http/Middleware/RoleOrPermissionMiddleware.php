<?php

namespace ItmoSoft\AccessControl\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;

class RoleOrPermissionMiddleware
{
    public function handle(Request $request, Closure $next, ...$abilities)
    {
        $user = $request->user();
        abort_unless($user, 401);
        foreach ($abilities as $ability) {
            if (method_exists($user, 'hasRole') && $user->hasRole($ability)) return $next($request);
            if (method_exists($user, 'hasPermissionTo') && $user->hasPermissionTo($ability)) return $next($request);
        }
        throw new AccessDeniedHttpException('You do not have the required role or permission.');
    }
}
