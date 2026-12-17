<?php

return [
    'table_prefix' => 'itmosoft_',
    'tables' => [
        'roles' => 'roles',
        'permissions' => 'permissions',
        'model_has_roles' => 'model_has_roles',
        'model_has_permissions' => 'model_has_permissions',
        'role_has_permissions' => 'role_has_permissions',
    ],
    'column_names' => [
        'model_morph_key' => 'model_id',
        'role_pivot_key' => 'role_id',
        'permission_pivot_key' => 'permission_id',
    ],
    'models' => [
        'role' => ItmoSoft\AccessControl\Models\Role::class,
        'permission' => ItmoSoft\AccessControl\Models\Permission::class,
    ],
    'default_guard' => 'web',
    // Optional callable returning the active tenant ID. Null means global roles only.
    'tenant_id_resolver' => null,
    'register_gate_check' => true,
];
