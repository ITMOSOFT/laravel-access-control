<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    public function up(): void
    {
        $prefix = config('access-control.table_prefix', 'itmosoft_');
        $tables = config('access-control.tables', []);
        $columns = config('access-control.column_names', []);
        $tableName = $prefix.($tables['role_has_permissions'] ?? 'role_has_permissions');
        $roleKey = $columns['role_pivot_key'] ?? 'role_id';

        if (! Schema::hasTable($tableName)) {
            return;
        }

        $indexes = Schema::getIndexes($tableName);
        $hasRoleLookup = collect($indexes)->contains(fn (array $index): bool =>
            ($index['columns'] ?? []) === [$roleKey]
        );

        if (! $hasRoleLookup) {
            Schema::table($tableName, function (Blueprint $table) use ($tableName, $roleKey): void {
                $table->index($roleKey, $this->indexName($tableName, 'role_lookup_index'));
            });
        }
    }

    public function down(): void
    {
        $prefix = config('access-control.table_prefix', 'itmosoft_');
        $tables = config('access-control.tables', []);
        $columns = config('access-control.column_names', []);
        $tableName = $prefix.($tables['role_has_permissions'] ?? 'role_has_permissions');
        $roleKey = $columns['role_pivot_key'] ?? 'role_id';

        if (! Schema::hasTable($tableName)) {
            return;
        }

        $expectedName = $this->indexName($tableName, 'role_lookup_index');
        $indexes = Schema::getIndexes($tableName);
        $exists = collect($indexes)->contains(fn (array $index): bool =>
            ($index['name'] ?? null) === $expectedName
        );

        if ($exists) {
            Schema::table($tableName, function (Blueprint $table) use ($expectedName): void {
                $table->dropIndex($expectedName);
            });
        }
    }

    private function indexName(string $table, string $suffix): string
    {
        $hash = substr(sha1($table), 0, 8);
        $maxBaseLength = 63 - strlen($hash) - strlen($suffix) - 2;
        $base = preg_replace('/[^a-zA-Z0-9_]/', '_', $table);

        return substr($base, 0, $maxBaseLength).'_'.$hash.'_'.$suffix;
    }
};
