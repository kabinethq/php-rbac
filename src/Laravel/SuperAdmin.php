<?php

namespace Kabinet\Rbac\Laravel;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Kabinet\Rbac\Rbac;

/**
 * `php artisan kabinet:super-admin ann@example.com`: gives a user the `Super admin` role (every permission), made
 * on first use. The first admin of a fresh install, who then hands out the rest in the panel. With the panel's
 * own users (`kabinet.users` = `kabinet`) a missing one is created, asking for the name and a password.
 */
final class SuperAdmin extends Command
{
    public const ROLE = 'Super admin';

    protected $signature = 'kabinet:super-admin {email : The user\'s email}';

    protected $description = 'Give a user every kabinet permission';

    public function handle(): int
    {
        $provider = config('auth.guards.kabinet.provider');
        if (config("auth.providers.{$provider}.driver") !== 'eloquent') {
            $this->error("The kabinet guard's user provider `{$provider}` is not an Eloquent one: give the role in the database (kabinet_role_user).");

            return self::FAILURE;
        }
        $model = config("auth.providers.{$provider}.model");
        $email = $this->argument('email');
        $user = $model::query()->where('email', $email)->first();
        if ($user === null && $model !== Admin::class) {
            $this->error("No user with the email {$email}.");

            return self::FAILURE;
        }
        $user ??= $this->admin($email);
        if ($user === null) {
            return self::FAILURE;
        }
        // Whatever a role of that name granted so far: the command's promise is every permission.
        $role = Role::query()->updateOrCreate(['name' => self::ROLE], ['permissions' => [Rbac::ALL]]);
        DB::table(Role::USERS)->insertOrIgnore(['role_id' => $role->getKey(), 'user_id' => (string) $user->getKey()]);
        $this->info("{$email} is a super admin.");

        return self::SUCCESS;
    }

    private function admin(string $email): ?Admin
    {
        $password = (string) $this->secret('Password (8+ characters)');
        if (mb_strlen($password) < 8) {
            $this->error('The password must be at least 8 characters.');

            return null;
        }

        return Admin::query()->create(['name' => $this->ask('Name', strstr($email, '@', true)), 'email' => $email, 'password' => $password]);
    }
}
