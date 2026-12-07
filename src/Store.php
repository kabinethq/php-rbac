<?php

namespace Kabinet\Rbac;

/** What the framework adapter gives RBAC: its users' roles, and which abilities its policies decide. */
interface Store
{
    /** @return list<string> the permissions of the user whose key is `userId`, every role's together; `*` for all */
    public function permissions(string $userId): array;

    /** Whether the app's policy for `model` has `ability` (or `scope`): then it narrows what RBAC grants. */
    public function hasPolicy(string $model, string $ability): bool;
}
