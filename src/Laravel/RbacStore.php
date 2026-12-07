<?php

namespace Kabinet\Rbac\Laravel;

use Illuminate\Support\Facades\Gate;
use Kabinet\Rbac\Store;

/** `kabinet/rbac` on Laravel: roles in `kabinet_roles` (`database/migrations`), policies from the Gate. */
final class RbacStore implements Store
{
    public function permissions(string $userId): array
    {
        return Role::permissionsOf($userId);
    }

    public function hasPolicy(string $model, string $ability): bool
    {
        $policy = Gate::getPolicyFor($model);

        return $policy !== null && method_exists($policy, $ability);
    }
}
