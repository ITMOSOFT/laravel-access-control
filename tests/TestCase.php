<?php
namespace ItmoSoft\AccessControl\Tests;

use Orchestra\Testbench\TestCase as Orchestra;
use ItmoSoft\AccessControl\AccessControlServiceProvider;

abstract class TestCase extends Orchestra
{
    protected function getPackageProviders($app): array { return [AccessControlServiceProvider::class]; }
    protected function defineEnvironment($app): void
    {
        $app['config']->set('database.default', 'testing');
        $app['config']->set('database.connections.testing', ['driver'=>'sqlite','database'=>':memory:','prefix'=>'','foreign_key_constraints'=>true]);
    }
}
