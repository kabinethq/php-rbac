# kabinet/rbac

Roles and permissions for kabinet (kabinet Pro), in front of the framework's policies:

- **Permissions come from the panel.** They are made from its resources (`orders.view`, `orders.update`…), actions
  with an ability of their own (`orders.ship`) and pages (`pages.reports`). Modules add theirs with `Rbac::extend`.
- **A role grants a set of them**, or `*` for every one.
- **The policy still decides which records.** Where the app's policy has the ability (or `scope`), it must agree
  too. Without one, RBAC alone decides, and a user who may view a resource sees all its records.

Its core depends on `kabinet/core` alone and wraps the core's access port (`Backend::wrapAccess`), so it works under
any adapter given a `Kabinet\Rbac\Store`. The Laravel layer, `Kabinet\Rbac\Laravel` (needs `kabinet/laravel`; its
service provider is auto-discovered), brings one: roles in the app's database, the roles and admins resources, the
panel's own users, `kabinet:super-admin`.

```php
Rbac::enable($panel->resource(RoleResource::class), app(Store::class)); // after the last registration
```

Docs: [Roles and permissions](docs/rbac.md) (published with the Laravel · PHP docs). License: kabinet Pro.
