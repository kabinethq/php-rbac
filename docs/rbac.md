# Roles and permissions

Roles and permissions come with the package `kabinet/rbac`. You give users roles in the panel itself,
and each role grants a set of permissions. The package builds the list of permissions from your resources, actions
and pages, so you don't declare them twice.

RBAC sits in front of your policies; it doesn't replace them:

1. **RBAC decides whether a user may do something at all**, such as update orders. Without the permission, the
   answer is no, whatever the policy says.
2. **The policy decides which records**, where you have one. If `OrderPolicy` has `update`, a user needs both the
   `orders.update` permission and the policy's yes. Its `scope` still picks the records they list.
3. **Without a policy method, RBAC alone decides.** A resource with no policy, or a policy without `scope`, shows
   every record to anyone who holds its `view` permission. A [custom resource](./sources)'s permissions follow
   its source: a report that only lists has only `view`.

## Installation

Install its Laravel adapter; it brings `kabinet/rbac` with it:

```bash
composer require kabinet/rbac-laravel
php artisan migrate
```

Its service provider is auto-discovered. The migration adds the `kabinet_roles`, `kabinet_role_user` and `kabinet_users` tables.

Enable RBAC where you build the panel, after the last resource and page. The roles resource comes with it, under
**Access** in the menu (a resource of your own named `roles` takes its place):

```php
use Kabinet\Rbac\Rbac;
use Kabinet\Rbac\Store;

$this->app->singleton(Kabinet::class, function () {
    $kabinet = (new Kabinet)
        ->allow(fn (User $user) => $user->is_staff)
        ->discover(app_path('Kabinet'), 'App\Kabinet');
    Rbac::enable($kabinet, app(Store::class));

    return $kabinet->validate();
});
```

Then give yourself every permission:

```bash
php artisan kabinet:user --admin you@example.com
```

The command creates a `Super admin` role on first use and gives it to that user. Hand out the other roles in the
panel, under **Access → Roles**.

Its menu, forms and permission names come in English and Ukrainian, by the app's locale. Another language, or
other words: add the English text as keys to the app's `lang/<locale>.json`, which wins.

## Permissions

A permission is a name. The package makes these from what you registered:

| Permission | What it opens |
| --- | --- |
| `orders.view` | the resource in the menu, its list and its records (`viewAny` and `view`) |
| `orders.create`, `orders.update`, `orders.delete` | the same abilities as the policy's |
| `orders.restore`, `orders.forceDelete` | the trash, for a soft-deleting resource |
| `orders.ship` | an action with its own ability: `Action::record('ship', …)->ability('ship')` |
| `pages.reports` | a page |

An action on the default `update` ability needs `orders.update`. To give an action its own checkbox, give it its own
ability. A page also keeps its own `allows()` check: the user needs both the permission and the page's yes.

A role may also hold `*`, which grants every permission, including the ones you add later.

::: warning Two resources on one model
The permission check gets a model, not a resource. Two resources on the same model share the permissions of the
one you registered first.
:::

### Your modules' permissions

A module adds its own permissions to the roles form with a `BuildingPermissions` listener:

```php
use Kabinet\Rbac\Laravel\BuildingPermissions;

Event::listen(fn (BuildingPermissions $event) => $event->catalog->add('Billing', [
    'billing.refund' => 'Refund',
    'billing.void' => 'Void',
]));
```

It checks them by name, such as in a standalone action's `authorize`:

```php
Action::standalone('refund', $handler)
    ->authorize(fn (User $user) => Rbac::current()->allows($user, 'billing.refund'));
```

## Giving users roles

Add `HasRoles` to your user model and a `Roles` field to your users resource. `Roles` is a
[`CheckboxList`](./fields#checkboxlist) of every role there is:

```php
use Kabinet\Rbac\Laravel\HasRoles;

class User extends Authenticatable
{
    use HasRoles;
}
```

```php
use Kabinet\Rbac\Laravel\Roles;

Form::make([
    TextInput::make('name')->required(),
    Roles::make('role_ids'),
]);
```

`role_ids` isn't a column. `HasRoles` reads it from `kabinet_role_user` (the panel gets it through the model's
`kabinetValues()`) and writes it there once the user is saved. The table keeps each user's key as a string, so integer, UUID and ULID keys all work.

Users give and take only what they hold themselves. A role can be given or taken only by someone who holds every
permission it grants, and a permission can be added to a role only by someone who holds it. So `admins.update` or
`roles.update` alone doesn't make anyone a super admin.

::: warning Keep `role_ids` out of mass assignment
`HasRoles` makes `role_ids` writable: `$user->fill(['role_ids' => [...]])` changes the user's roles. If your own
endpoints fill the user model from a request, such as a profile form with `$request->all()`, list `role_ids` in
`$guarded` or leave it out of `$fillable`, or anyone could give themselves a role.
:::

## The panel's own users

By default the panel signs in your app's users. To keep admins apart from them, turn on the panel's own users in
`config/kabinet.php` (`kabinet.users` = `app` is the default):

```php
'users' => 'kabinet',
```

The package defines a `kabinet` user provider, and the `kabinet` guard then signs in `Kabinet\Rbac\Laravel\Admin` from the `kabinet_users` table. Their
resource, **Access → Admins**, comes with them.

`kabinet:user` creates a missing admin, asking for a name and a password; `--admin` also makes them a super admin. The admins form uses a
[`Password`](./fields#password) field: it never shows the stored password, and blank keeps the current one.

Your `allow()` rule still runs. With the panel's own users, `fn ($admin) => true` is usually enough.
