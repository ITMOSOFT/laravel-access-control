<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    public function up(): void
    {
        $prefix = config('access-control.table_prefix', 'itmosoft_');
        $tables = config('access-control.tables', []);
        $tableName = $prefix.($tables['model_has_permissions'] ?? 'model_has_permissions');
        $permissionPivotKey = config('access-control.column_names.permission_pivot_key', 'permission_id');
        $morphKey = config('access-control.column_names.model_morph_key', 'model_id');
        $indexName = fn (string $suffix): string => $this->indexName($tableName, $suffix);

        if (! Schema::hasTable($tableName)) {
            return;
        }

        if (! Schema::hasColumn($tableName, 'tenant_id')) {
            Schema::table($tableName, function (Blueprint $table): void {
                // Empty string represents direct permissions in the global context.
                // String storage supports both integer and UUID/ULID tenant identifiers.
                $table->string('tenant_id', 64)->default('');
            });
        }

        $indexes = Schema::getIndexes($tableName);
        $primary = collect($indexes)->first(fn (array $index): bool => (bool) ($index['primary'] ?? false));
        $primaryColumns = $primary['columns'] ?? [];

        if (! in_array('tenant_id', $primaryColumns, true)) {
            // MySQL needs a child-side index for the FK while the primary key is replaced.
            // Laravel issues DROP PRIMARY KEY and ADD PRIMARY KEY as separate ALTERs.
            $supportIndexName = $indexName('related_support_index');
            $hasSupportIndex = collect($indexes)->contains(fn (array $index): bool =>
                ! (bool) ($index['primary'] ?? false)
                && ($index['columns'][0] ?? null) === $permissionPivotKey
            );

            if (! $hasSupportIndex) {
                Schema::table($tableName, function (Blueprint $table) use ($permissionPivotKey, $supportIndexName): void {
                    $table->index($permissionPivotKey, $supportIndexName);
                });
            }

            $oldPrimaryName = $primary['name'] ?? $this->indexName($tableName, 'model_primary');
            Schema::table($tableName, function (Blueprint $table) use ($oldPrimaryName, $permissionPivotKey, $morphKey, $indexName): void {
                $table->dropPrimary($oldPrimaryName);
                $table->primary(
                    [$permissionPivotKey, 'model_type', $morphKey, 'tenant_id'],
                    $indexName('model_tenant_primary')
                );
            });
        }

        $indexes = Schema::getIndexes($tableName);
        $hasTenantLookupIndex = collect($indexes)->contains(fn (array $index): bool => ($index['name'] ?? null) === $indexName('model_tenant_index'));
        if (! $hasTenantLookupIndex) {
            Schema::table($tableName, function (Blueprint $table) use ($morphKey, $indexName): void {
                $table->index(['model_type', $morphKey, 'tenant_id'], $indexName('model_tenant_index'));
            });
        }
    }

    public function down(): void
    {
        $prefix = config('access-control.table_prefix', 'itmosoft_');
        $tables = config('access-control.tables', []);
        $tableName = $prefix.($tables['model_has_permissions'] ?? 'model_has_permissions');
        $permissionPivotKey = config('access-control.column_names.permission_pivot_key', 'permission_id');
        $morphKey = config('access-control.column_names.model_morph_key', 'model_id');

        if (! Schema::hasTable($tableName) || ! Schema::hasColumn($tableName, 'tenant_id')) {
            return;
        }

        $indexName = fn (string $suffix): string => $this->indexName($tableName, $suffix);
        $indexes = Schema::getIndexes($tableName);
        $primary = collect($indexes)->first(fn (array $index): bool => (bool) ($index['primary'] ?? false));
        $primaryColumns = $primary['columns'] ?? [];

        if (in_array('tenant_id', $primaryColumns, true)) {
            $currentPrimaryName = $primary['name'] ?? $indexName('model_tenant_primary');
            Schema::table($tableName, function (Blueprint $table) use ($currentPrimaryName, $permissionPivotKey, $morphKey, $indexName): void {
                $table->dropPrimary($currentPrimaryName);
                $table->primary(
                    [$permissionPivotKey, 'model_type', $morphKey],
                    $indexName('model_primary')
                );
            });
        }

        $indexes = Schema::getIndexes($tableName);
        $supportIndexName = $indexName('related_support_index');
        if (collect($indexes)->contains(fn (array $index): bool => ($index['name'] ?? null) === $supportIndexName)) {
            Schema::table($tableName, function (Blueprint $table) use ($supportIndexName): void {
                $table->dropIndex($supportIndexName);
            });
        }

        $indexes = Schema::getIndexes($tableName);
        if (collect($indexes)->contains(fn (array $index): bool => ($index['name'] ?? null) === $indexName('model_tenant_index'))) {
            Schema::table($tableName, function (Blueprint $table) use ($indexName): void {
                $table->dropIndex($indexName('model_tenant_index'));
            });
        }

        Schema::table($tableName, function (Blueprint $table): void {
            $table->dropColumn('tenant_id');
        });
    }

    private function indexName(string $table, string $suffix): string
    {
        $hash = substr(sha1($table), 0, 8);
        $maxBaseLength = 63 - strlen($hash) - strlen($suffix) - 2;
        $base = preg_replace('/[^a-zA-Z0-9_]/', '_', $table);

        return substr($base, 0, $maxBaseLength).'_'.$hash.'_'.$suffix;
    }
};
