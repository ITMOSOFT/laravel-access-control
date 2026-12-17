<?php

namespace ItmoSoft\AccessControl\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;

class RoleMiddleware
{
    public function handle(Request $request, Closure $next, ...$roles)
    {
        $user = $request->user();
        abort_unless($user, 401);
        if (method_exists($user, 'hasAnyRole') && $user->hasAnyRole(...$roles)) return $next($request);
        throw new AccessDeniedHttpException('You do not have the required role.');
    }
}
