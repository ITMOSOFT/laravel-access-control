<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    public function up(): void
    {
        $prefix = config('access-control.table_prefix', 'itmosoft_');
        $tables = config('access-control.tables', []);
        $name = fn ($key) => $prefix.($tables[$key] ?? $key);
        $rolePivotKey = config('access-control.column_names.role_pivot_key', 'role_id');
        $permissionPivotKey = config('access-control.column_names.permission_pivot_key', 'permission_id');
        $morphKey = config('access-control.column_names.model_morph_key', 'model_id');
        // Index names must be unique across SQLite databases, not merely per table.
        // Keep names within PostgreSQL's 63-byte and MySQL's 64-character limits.
        $indexName = function (string $table, string $suffix): string {
            $hash = substr(sha1($table), 0, 8);
            $maxBaseLength = 63 - strlen($hash) - strlen($suffix) - 2;
            $base = preg_replace('/[^a-zA-Z0-9_]/', '_', $table);

            return substr($base, 0, $maxBaseLength).'_'.$hash.'_'.$suffix;
        };

        Schema::create($name('roles'), function (Blueprint $table) use ($name, $indexName) {
            $table->bigIncrements('id');
            $table->string('name');
            $table->string('display_name')->nullable();
            $table->string('guard_name')->default('web');
            $table->unsignedBigInteger('tenant_id')->nullable();
            // Non-null normalized tenant key makes global-role uniqueness portable
            // across SQLite, MySQL and PostgreSQL (NULLs are otherwise distinct).
            $table->string('tenant_scope', 64)->default('');
            $table->index('tenant_id', $indexName($name('roles'), 'tenant_index'));
            $table->boolean('is_system')->default(false);
            $table->timestamps();
            $table->unique(['name', 'guard_name', 'tenant_scope'], $indexName($name('roles'), 'name_guard_scope_unique'));
        });
        Schema::create($name('permissions'), function (Blueprint $table) use ($name, $indexName) {
            $table->bigIncrements('id');
            $table->string('name');
            $table->string('display_name')->nullable();
            $table->string('guard_name')->default('web');
            $table->string('group')->nullable();
            $table->index('group', $indexName($name('permissions'), 'group_index'));
            $table->text('description')->nullable();
            $table->timestamps();
            $table->unique(['name', 'guard_name'], $indexName($name('permissions'), 'name_guard_unique'));
        });
        Schema::create($name('role_has_permissions'), function (Blueprint $table) use ($name, $indexName, $rolePivotKey, $permissionPivotKey) {
            $table->unsignedBigInteger($permissionPivotKey);
            $table->unsignedBigInteger($rolePivotKey);
            $table->foreign($permissionPivotKey, $indexName($name('role_has_permissions'), 'permission_fk'))->references('id')->on($name('permissions'))->cascadeOnDelete();
            $table->foreign($rolePivotKey, $indexName($name('role_has_permissions'), 'role_fk'))->references('id')->on($name('roles'))->cascadeOnDelete();
            $table->primary([$permissionPivotKey, $rolePivotKey], $indexName($name('role_has_permissions'), 'role_permission_primary'));
        });

        foreach (['model_has_roles' => ['key' => $rolePivotKey, 'related' => 'roles'], 'model_has_permissions' => ['key' => $permissionPivotKey, 'related' => 'permissions']] as $tableKey => $definition) {
            Schema::create($name($tableKey), function (Blueprint $table) use ($name, $indexName, $tableKey, $definition, $morphKey) {
                $relatedKey = $definition['key'];
                $table->unsignedBigInteger($relatedKey);
                $table->string('model_type');
                $table->unsignedBigInteger($morphKey);
                if ($definition['related'] === 'permissions') {
                    $table->string('effect')->default('allow');
                }
                $table->index(['model_type', $morphKey], $indexName($name($tableKey), 'model_index'));
                $table->foreign($relatedKey, $indexName($name($tableKey), 'related_fk'))->references('id')->on($name($definition['related']))->cascadeOnDelete();
                $table->primary([$relatedKey, 'model_type', $morphKey], $indexName($name($tableKey), 'model_primary'));
            });
        }
    }

    public function down(): void
    {
        $prefix = config('access-control.table_prefix', 'itmosoft_'); $tables = config('access-control.tables', []);
        foreach (['model_has_permissions','model_has_roles','role_has_permissions','permissions','roles'] as $key) Schema::dropIfExists($prefix.($tables[$key] ?? $key));
    }
};
