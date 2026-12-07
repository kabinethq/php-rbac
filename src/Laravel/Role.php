<?php

namespace Kabinet\Rbac\Laravel;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\DB;

/** A role of `kabinet/rbac`: the permissions it grants. Who holds it is `kabinet_role_user` (`HasRoles`). */
final class Role extends Model
{
    public const USERS = 'kabinet_role_user';

    protected $table = 'kabinet_roles';

    protected $guarded = [];

    protected $casts = ['permissions' => 'array'];

    /** @return list<string> the permissions of the user whose key is `userId`, every role's together */
    public static function permissionsOf(string $userId): array
    {
        $lists = DB::table('kabinet_roles')->join(self::USERS, 'kabinet_roles.id', '=', self::USERS.'.role_id')
            ->where(self::USERS.'.user_id', $userId)->pluck('permissions');

        return array_values(array_unique(array_merge([], ...$lists->map(fn (string $json) => json_decode($json, true) ?? [])->all())));
    }
}
