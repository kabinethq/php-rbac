<?php

namespace Kabinet\Rbac;

use Kabinet\Backend;
use Kabinet\Http\HttpError;
use Kabinet\Ports\Access;
use Throwable;

/**
 * The access port with RBAC in front: a resource's ability needs its permission first, then the policy's
 * yes where the app's policy has that ability. Models no resource shows go by their policies alone.
 */
final class RbacAccess implements Access
{
    public function __construct(private readonly Rbac $rbac, private readonly Access $policies, private readonly Store $store) {}

    public function allows(object $user, string $ability, string|object $subject): bool
    {
        $model = is_string($subject) ? $subject : $subject::class;
        if (! $this->granted($user, $model, $ability)) {
            return false;
        }

        return ! $this->decidedByPolicy($model, $ability) || $this->policies->allows($user, $ability, $subject);
    }

    public function denial(object $user, string $ability, object $record): ?string
    {
        if (! $this->granted($user, $record::class, $ability)) {
            return 'Forbidden';
        }

        return $this->decidedByPolicy($record::class, $ability) ? $this->policies->denial($user, $ability, $record) : null;
    }

    /** The policy's `scope` where it has one; else every record of a resource the user may view, and none of one they may not. */
    public function scope(object $user, object $query): object
    {
        $model = Backend::queries()->model($query);
        if (! $this->granted($user, $model, 'view')) {
            // No records: a key is never null.
            Backend::queries()->where($query, Backend::records()->keyName($model), '=', null);

            return $query;
        }

        return $this->decidedByPolicy($model, 'scope') ? $this->policies->scope($user, $query) : $query;
    }

    public function id(object $user): string
    {
        return $this->policies->id($user);
    }

    public function refusal(Throwable $failure): ?HttpError
    {
        return $this->policies->refusal($failure);
    }

    /** Whether RBAC lets `user` do `ability` on `model`: yes for a model no resource shows. */
    private function granted(object $user, string $model, string $ability): bool
    {
        $permission = $this->rbac->permission($model, $ability);

        return $permission === null || $this->rbac->allows($user, $permission);
    }

    /** Whether the policy has a say: always for a model no resource shows, as RBAC has none there. */
    private function decidedByPolicy(string $model, string $ability): bool
    {
        return $this->rbac->permission($model, $ability) === null || $this->store->hasPolicy($model, $ability);
    }
}
