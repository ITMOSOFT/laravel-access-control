<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    public function up(): void
    {
        $prefix = config('access-control.table_prefix', 'itmosoft_');
        $tables = config('access-control.tables', []);
        $tableName = $prefix.($tables['roles'] ?? 'roles');

        if (! Schema::hasTable($tableName)) {
            return;
        }

        if (! Schema::hasColumn($tableName, 'tenant_scope')) {
            Schema::table($tableName, function (Blueprint $table): void {
                $table->string('tenant_scope', 64)->default('');
            });
        }

        // Backfill in bounded batches so existing installations with many roles
        // do not need to load the entire table into memory.
        DB::table($tableName)->select(['id', 'tenant_id'])->orderBy('id')->chunkById(500, function ($roles) use ($tableName): void {
            foreach ($roles as $role) {
                DB::table($tableName)->where('id', $role->id)->update([
                    'tenant_scope' => $role->tenant_id === null ? '' : (string) $role->tenant_id,
                ]);
            }
        });

        $duplicate = DB::table($tableName)
            ->select(['name', 'guard_name', 'tenant_scope'])
            ->groupBy('name', 'guard_name', 'tenant_scope')
            ->havingRaw('COUNT(*) > 1')
            ->first();

        if ($duplicate !== null) {
            throw new RuntimeException(sprintf(
                'Cannot enforce role uniqueness: duplicate role "%s" exists for guard "%s" and tenant scope "%s". Resolve duplicate roles before rerunning migrations.',
                $duplicate->name,
                $duplicate->guard_name,
                $duplicate->tenant_scope
            ));
        }

        $indexes = Schema::getIndexes($tableName);
        $hasScopedUnique = collect($indexes)->contains(fn (array $index): bool =>
            (bool) ($index['unique'] ?? false)
            && ($index['columns'] ?? []) === ['name', 'guard_name', 'tenant_scope']
        );

        if ($hasScopedUnique) {
            return;
        }

        // Remove the previous nullable-tenant unique index. SQL engines treat
        // NULLs as distinct in unique indexes, which allowed duplicate globals.
        foreach ($indexes as $index) {
            if ((bool) ($index['unique'] ?? false) && ($index['columns'] ?? []) === ['name', 'guard_name', 'tenant_id']) {
                Schema::table($tableName, function (Blueprint $table) use ($index): void {
                    $table->dropUnique($index['name']);
                });
            }
        }

        $scopedIndexName = $this->indexName($tableName, 'name_guard_scope_unique');
        Schema::table($tableName, function (Blueprint $table) use ($scopedIndexName): void {
            $table->unique(['name', 'guard_name', 'tenant_scope'], $scopedIndexName);
        });
    }

    public function down(): void
    {
        $prefix = config('access-control.table_prefix', 'itmosoft_');
        $tables = config('access-control.tables', []);
        $tableName = $prefix.($tables['roles'] ?? 'roles');

        if (! Schema::hasTable($tableName) || ! Schema::hasColumn($tableName, 'tenant_scope')) {
            return;
        }

        $indexes = Schema::getIndexes($tableName);
        foreach ($indexes as $index) {
            if ((bool) ($index['unique'] ?? false) && ($index['columns'] ?? []) === ['name', 'guard_name', 'tenant_scope']) {
                Schema::table($tableName, function (Blueprint $table) use ($index): void {
                    $table->dropUnique($index['name']);
                });
            }
        }

        Schema::table($tableName, function (Blueprint $table): void {
            $table->dropColumn('tenant_scope');
        });

        $indexes = Schema::getIndexes($tableName);
        $hasLegacyUnique = collect($indexes)->contains(fn (array $index): bool =>
            (bool) ($index['unique'] ?? false)
            && ($index['columns'] ?? []) === ['name', 'guard_name', 'tenant_id']
        );

        if (! $hasLegacyUnique) {
            $legacyIndexName = $this->indexName($tableName, 'name_guard_tenant_unique');
            Schema::table($tableName, function (Blueprint $table) use ($legacyIndexName): void {
                $table->unique(['name', 'guard_name', 'tenant_id'], $legacyIndexName);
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
