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

        Schema::create($name('roles'), function (Blueprint $table) {
            $table->bigIncrements('id');
            $table->string('name');
            $table->string('display_name')->nullable();
            $table->string('guard_name')->default('web');
            $table->unsignedBigInteger('tenant_id')->nullable()->index();
            $table->boolean('is_system')->default(false);
            $table->timestamps();
            $table->unique(['name', 'guard_name', 'tenant_id'], 'itmo_roles_name_guard_tenant_unique');
        });
        Schema::create($name('permissions'), function (Blueprint $table) {
            $table->bigIncrements('id');
            $table->string('name');
            $table->string('display_name')->nullable();
            $table->string('guard_name')->default('web');
            $table->string('group')->nullable()->index();
            $table->text('description')->nullable();
            $table->timestamps();
            $table->unique(['name', 'guard_name'], 'itmo_permissions_name_guard_unique');
        });
        $rolePivotKey = config('access-control.column_names.role_pivot_key', 'role_id');
        $permissionPivotKey = config('access-control.column_names.permission_pivot_key', 'permission_id');
        $morphKey = config('access-control.column_names.model_morph_key', 'model_id');

        Schema::create($name('role_has_permissions'), function (Blueprint $table) use ($name, $rolePivotKey, $permissionPivotKey) {
            $table->unsignedBigInteger($permissionPivotKey);
            $table->unsignedBigInteger($rolePivotKey);
            $table->foreign($permissionPivotKey)->references('id')->on($name('permissions'))->cascadeOnDelete();
            $table->foreign($rolePivotKey)->references('id')->on($name('roles'))->cascadeOnDelete();
            $table->primary([$permissionPivotKey, $rolePivotKey]);
        });

        foreach (['model_has_roles' => ['key' => $rolePivotKey, 'related' => 'roles'], 'model_has_permissions' => ['key' => $permissionPivotKey, 'related' => 'permissions']] as $tableKey => $definition) {
            Schema::create($name($tableKey), function (Blueprint $table) use ($name, $definition, $morphKey) {
                $relatedKey = $definition['key'];
                $table->unsignedBigInteger($relatedKey);
                $table->string('model_type');
                $table->unsignedBigInteger($morphKey);
                if ($definition['related'] === 'permissions') $table->string('effect')->default('allow');
                $table->index(['model_type', $morphKey], $name($relatedKey.'_model_index'));
                $table->foreign($relatedKey)->references('id')->on($name($definition['related']))->cascadeOnDelete();
                $table->primary([$relatedKey, 'model_type', $morphKey], $name($relatedKey.'_model_primary'));
            });
        }
    }

    public function down(): void
    {
        $prefix = config('access-control.table_prefix', 'itmosoft_'); $tables = config('access-control.tables', []);
        foreach (['model_has_permissions','model_has_roles','role_has_permissions','permissions','roles'] as $key) Schema::dropIfExists($prefix.($tables[$key] ?? $key));
    }
};
