<?php

namespace Kabinet\Rbac\Laravel;

use Illuminate\Support\ServiceProvider;
use Kabinet\Panel;
use Kabinet\Rbac\Catalog;
use Kabinet\Rbac\Rbac;
use Kabinet\Rbac\Store;

/**
 * `kabinet/rbac` on Laravel (auto-discovered, next to `kabinet/laravel`'s provider): roles in this app's database,
 * `kabinet:super-admin`, and with `kabinet.users` = `kabinet` the panel's own users (`Admin`).
 */
final class RbacServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->bind(Store::class, RbacStore::class);

        // `kabinet/laravel`'s guard signs in the `kabinet` user provider when there is one (it looks at boot).
        if ($this->app['config']->get('kabinet.users') === 'kabinet') {
            $this->app['config']->set('auth.providers.kabinet', ['driver' => 'eloquent', 'model' => Admin::class]);
        }
    }

    public function boot(): void
    {
        $this->loadMigrationsFrom(__DIR__.'/../../database/migrations');

        $this->callAfterResolving(Panel::class, function (Panel $panel) {
            // The app enabled RBAC while building the panel, if at all.
            Rbac::of($panel)?->extend(fn (Catalog $catalog) => event(new BuildingPermissions($catalog)));
        });

        if ($this->app->runningInConsole()) {
            $this->commands([SuperAdmin::class]);
        }
    }
}
