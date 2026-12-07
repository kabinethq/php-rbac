<?php

namespace Kabinet\Rbac;

use Kabinet\Backend;

/** Every permission a role may grant, in groups: what the roles form offers. */
final class Catalog
{
    /** @var array<string, array<string, string>> permission labels by name, by group label */
    private array $groups = [];

    /** @param  array<string, string>  $permissions  labels by name, such as `['reports.export' => 'Export']` */
    public function add(string $group, array $permissions): self
    {
        $this->groups[$group] = [...$this->groups[$group] ?? [], ...$permissions];

        return $this;
    }

    public function has(string $permission): bool
    {
        foreach ($this->groups as $permissions) {
            if (isset($permissions[$permission])) {
                return true;
            }
        }

        return false;
    }

    /** @return list<array{value: string, label: string, group: string}> as a `CheckboxList` takes them, translated */
    public function options(): array
    {
        $t = Backend::translator();
        $options = [];
        foreach ($this->groups as $group => $permissions) {
            foreach ($permissions as $value => $label) {
                $options[] = ['value' => $value, 'label' => $t->translate($label), 'group' => $t->translate($group)];
            }
        }

        return $options;
    }
}
