<?php

namespace Kabinet\Rbac\Tests\Laravel;

use Kabinet\Laravel\Tests\Fixtures\User;
use Kabinet\Rbac\Laravel\HasRoles;

/** The fixtures' user with roles. */
final class Member extends User
{
    use HasRoles;

    protected $table = 'users';
}
