<?php

namespace Kabinet\Rbac\Laravel;

use Kabinet\Form\CheckboxList;
use Kabinet\Rbac\Rbac;
use Kabinet\Validation\Rule;

/** A user's roles, ticked from every role there is: `Roles::make('role_ids')` on a model with `HasRoles`. */
final class Roles extends CheckboxList
{
    public static function make(string $key): static
    {
        return parent::make($key)->label('Roles')->options(fn () => Role::query()->orderBy('name')->pluck('name', 'id')->all());
    }

    /**
     * One gives or takes only roles whose every permission one holds, else `admins.update` is every permission:
     * give oneself `Super admin`. Roles the edit keeps aren't checked.
     */
    public function rules(?object $record, bool $required, object $user): array
    {
        return [...parent::rules($record, $required, $user), Rule::of(function (mixed $value) use ($record, $user) {
            if (! is_array($value)) {
                return null;
            }
            $value = array_filter($value, 'is_string');
            $current = $record?->exists ? $record->{$this->key} : [];
            // Looked up in PHP, not by the ids sent: those aren't checked against the options yet.
            $roles = Role::query()->pluck('permissions', 'id')->mapWithKeys(fn (array $permissions, $id) => [(string) $id => $permissions]);
            $permissions = $roles->only([...array_diff($value, $current), ...array_diff($current, $value)])->flatten()->unique();

            return $permissions->every(fn (string $permission) => Rbac::current()->allows($user, $permission))
                ? null
                : 'You may only give or take roles whose permissions you hold.';
        })];
    }
}
