<?php

namespace Kabinet\Rbac\Laravel;

use Kabinet\Form\Form;
use Kabinet\Form\TextInput;
use Kabinet\Rbac\Permissions;
use Kabinet\Resource;
use Kabinet\Table\Table;
use Kabinet\Table\TextColumn;

/** Roles and what they grant. Who may manage them is RBAC's too: `roles.*`. */
final class RoleResource extends Resource
{
    public const MODEL = Role::class;

    public const NAME = 'roles';

    public const LABEL = 'Roles';

    public const GROUP = ['Access'];

    public const ICON = 'shield';

    public function form(): Form
    {
        return Form::make([
            TextInput::make('name')->required()->maxLength(255)->unique(),
            Permissions::make('permissions'),
        ]);
    }

    public function table(): Table
    {
        return Table::make()->columns([TextColumn::make('name')->sortable()->searchable()]);
    }

    public function bulkDeletes(): ?\Closure
    {
        // Each role still needs `roles.delete`.
        return fn (object $user) => true;
    }
}
