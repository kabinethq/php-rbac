<?php

namespace Kabinet\Rbac;

use Kabinet\Backend;
use Kabinet\Form\CheckboxList;
use Kabinet\Validation\Rule;

/** A role's permissions: everything (`*`), or any of the catalog's, ticked by group. */
final class Permissions extends CheckboxList
{
    public static function make(string $key): static
    {
        $t = Backend::translator();

        return parent::make($key)->label($t->translate('Permissions'))->options(fn () => [
            ['value' => Rbac::ALL, 'label' => $t->translate('All permissions, present and future'), 'group' => $t->translate('Everything')],
            ...Rbac::current()->catalog()->options(),
        ]);
    }

    /**
     * One grants only what one holds, else `roles.update` on a role one has is every permission (`*`). Only what
     * the edit adds: what the role already grants may stay, so it can be renamed by someone who holds less.
     */
    public function rules(?object $record, bool $required, object $user): array
    {
        $granted = $record === null ? [] : (array) (Backend::records()->get($record, $this->key) ?? []);
        $holds = fn (string $permission) => in_array($permission, $granted, true) || Rbac::current()->allows($user, $permission);

        return [...parent::rules($record, $required, $user), Rule::of(fn (mixed $value) => is_array($value)
            && array_filter($value, fn (mixed $permission) => is_string($permission) && ! $holds($permission)) !== []
            ? 'You may only grant permissions you hold.'
            : null)];
    }
}
