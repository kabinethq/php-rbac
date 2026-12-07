# kabinet/rbac

Roles and permissions for [kabinet](https://kabinethq.com) panels: users get roles in the panel itself, and
each role grants permissions made from your resources, actions and pages.

## Requirements

- PHP 8.3+
- `kabinet/core` 0.1
- An adapter that stores the roles: `kabinet/rbac-laravel` (Laravel 9.52 – 13). Composer asks for one
  (`kabinet/rbac-adapter`).

## Install

Install the adapter for your framework; it brings `kabinet/rbac` with it:

```sh
composer require kabinet/rbac-laravel
php artisan migrate        # kabinet_roles, kabinet_role_user, kabinet_users
```

On Laravel its service provider is auto-discovered.

## Quick start

Enable it where you build the panel, after the last resource and page, and register the roles resource:

```php
use Kabinet\Rbac\Laravel\RoleResource;
use Kabinet\Rbac\Rbac;
use Kabinet\Rbac\Store;

$this->app->singleton(Kabinet::class, function () {
    $kabinet = (new Kabinet)
        ->allow(fn (User $user) => $user->is_staff)
        ->discover(app_path('Kabinet'), 'App\Kabinet')
        ->resource(RoleResource::class);
    Rbac::enable($kabinet, app(Store::class));

    return $kabinet->validate();
});
```

Then give yourself every permission and hand out the other roles under **Access → Roles**:

```sh
php artisan kabinet:user --admin you@example.com
```

## How it decides

- Permissions come from the panel: `orders.view`, `orders.update`…, actions with an ability of their own
  (`orders.ship`) and pages (`pages.reports`). Modules add theirs.
- A role grants a set of them, or `*` for every one.
- RBAC sits in front of your policies: where a policy has the ability (or `scope`), it must agree too. Without
  one, RBAC alone decides.

The core of the package depends on `kabinet/core` only and wraps its access port, so another adapter can use
it with its own `Kabinet\Rbac\Store`.

## Learn more

- Docs: https://kabinethq.com/backends/laravel-php/rbac

## License

MIT. See [LICENSE](LICENSE).
