<?php

namespace Kabinet\Rbac\Laravel;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\DB;

/**
 * Roles on a user model: `role_ids`, read and written as the `Roles` field has them. Kept in `kabinet_role_user` by
 * the user's key as a string, not a relation: the column is text whatever the users' key, and Postgres won't compare
 * text with an integer.
 */
trait HasRoles
{
    /** @var list<string>|null the roles a form set, written once the user is saved (a new one has no key before) */
    private ?array $pendingRoleIds = null;

    public static function bootHasRoles(): void
    {
        static::saved(function (Model $user) {
            if ($user->pendingRoleIds === null) {
                return;
            }
            $key = (string) $user->getKey();
            DB::table(Role::USERS)->where('user_id', $key)->delete();
            DB::table(Role::USERS)->insert(array_map(fn (string $role) => ['role_id' => $role, 'user_id' => $key], $user->pendingRoleIds));
            $user->pendingRoleIds = null;
        });
        // A soft delete keeps the roles for a restore; not `trashed()`: a force delete of a trashed user is trashed too.
        static::deleted(fn (Model $user) => method_exists($user, 'isForceDeleting') && ! $user->isForceDeleting()
            ? null
            : DB::table(Role::USERS)->where('user_id', (string) $user->getKey())->delete());
    }

    /** @return list<string> */
    public function getRoleIdsAttribute(): array
    {
        if ($this->pendingRoleIds !== null || ! $this->exists) {
            return $this->pendingRoleIds ?? [];
        }

        return DB::table(Role::USERS)->where('user_id', (string) $this->getKey())->orderBy('role_id')
            ->pluck('role_id')->map(fn ($role) => (string) $role)->all();
    }

    /**
     * The panel reads `role_ids` from here (`kabinet/laravel`'s records), not from `$appends`: that would put it,
     * and a query, in every JSON of the app's users.
     *
     * @return array{role_ids: list<string>}
     */
    public function kabinetValues(): array
    {
        // ponytail: a query per record, a list of users included; eager-load it if a users table gets slow.
        return ['role_ids' => $this->role_ids];
    }

    /** @param  list<string>|null  $roles */
    public function setRoleIdsAttribute(?array $roles): void
    {
        $this->pendingRoleIds = array_values(array_unique(array_map('strval', $roles ?? [])));
    }
}
