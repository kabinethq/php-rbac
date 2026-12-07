<?php

namespace Kabinet\Rbac\Tests\Laravel;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\SoftDeletes;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Kabinet\Laravel\KabinetServiceProvider;
use Kabinet\Laravel\Run;
use Kabinet\Laravel\RunAction;
use Kabinet\Laravel\StoredNotification;
use Kabinet\Laravel\Tests\Fixtures\Note;
use Kabinet\Laravel\Tests\Fixtures\NoteResource;
use Kabinet\Laravel\Tests\Fixtures\Post;
use Kabinet\Laravel\Tests\Fixtures\PostResource;
use Kabinet\Laravel\Tests\Fixtures\User;
use Kabinet\Laravel\Tests\TestCase;
use Kabinet\Panel;
use Kabinet\Rbac\Catalog;
use Kabinet\Rbac\Laravel\Admin;
use Kabinet\Rbac\Laravel\AdminResource;
use Kabinet\Rbac\Laravel\BuildingPermissions;
use Kabinet\Rbac\Laravel\HasRoles;
use Kabinet\Rbac\Laravel\RbacServiceProvider;
use Kabinet\Rbac\Laravel\Role;
use Kabinet\Rbac\Laravel\RoleResource;
use Kabinet\Rbac\Laravel\SuperAdmin;
use Kabinet\Rbac\Rbac;
use Kabinet\Rbac\Store;

/** `kabinet/rbac` on Laravel: roles in the database, in front of `kabinet/laravel`'s test fixtures and their policies. */
final class RbacTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('auth.providers.users.model', Member::class);
        $app->register(RbacServiceProvider::class);
        $app->singleton(Panel::class, function ($app) {
            $panel = (new Panel)->allow(fn (object $user) => true)
                ->resource(PostResource::class)->resource(NoteResource::class)
                ->resource(RoleResource::class)->resource(AdminResource::class);
            Rbac::enable($panel, $app->make(Store::class));

            return $panel;
        });
    }

    protected function user(string $email = 'ann@example.test', bool $allowed = true): Member
    {
        return Member::query()->findOrFail(parent::user($email, $allowed)->getKey());
    }

    /** @param  list<string>  $permissions */
    private function holding(array $permissions, ?object $user = null): object
    {
        $user ??= $this->user();
        $role = Role::query()->create(['name' => 'Role '.(Role::query()->count() + 1), 'permissions' => $permissions]);
        DB::table(Role::USERS)->insert(['role_id' => $role->id, 'user_id' => (string) $user->getKey()]);

        return $user;
    }

    public function test_without_a_role_the_user_sees_nothing(): void
    {
        $this->signIn($this->user());

        $this->getJson('/kabinet/bootstrap')->assertOk()->assertJsonPath('menu', []);
        $this->getJson('/kabinet/resources/posts/records')->assertForbidden();
    }

    public function test_a_role_opens_a_resource_and_the_policy_still_picks_the_records(): void
    {
        $ann = $this->signIn($this->holding(['posts.view']));
        $bob = $this->user('bob@example.test');
        Post::create(['title' => 'Mine', 'status' => 'draft', 'user_id' => $ann->id]);
        Post::create(['title' => 'Hidden', 'status' => 'draft', 'user_id' => $bob->id]);

        $this->getJson('/kabinet/bootstrap')->assertOk()->assertJsonPath('menu', [['label' => 'Posts', 'resource' => 'posts']]);
        $this->assertSame(['Mine'], $this->getJson('/kabinet/resources/posts/records')->assertOk()->json('data.*.values.title'));
        // The policy lets anyone create; RBAC doesn't.
        $this->postJson('/kabinet/resources/posts/records', ['values' => ['title' => 'New', 'status' => 'draft']])->assertForbidden();
    }

    public function test_without_a_policy_scope_rbac_shows_every_record(): void
    {
        // `NotePolicy` has no `scope`: on its own the panel refuses to list notes.
        Note::create(['body' => 'One']);
        $this->signIn($this->holding(['notes.view']));

        $this->assertSame(['One'], $this->getJson('/kabinet/resources/notes/records')->assertOk()->json('data.*.values.body'));
    }

    public function test_a_super_admin_manages_roles_from_the_catalog(): void
    {
        Event::listen(fn (BuildingPermissions $event) => $event->catalog->add('Billing', ['billing.refund' => 'Refund']));
        $this->signIn($this->holding([Rbac::ALL]));

        $form = $this->getJson('/kabinet/resources/roles/schema')->assertOk()->json('form');
        $this->assertSame('CheckboxList', $form[1]['component']);
        $this->assertSame(['Everything', 'Posts', 'Notes', 'Roles', 'Admins', 'Billing'], array_values(array_unique(array_column($form[1]['props']['options'], 'group'))));

        $this->postJson('/kabinet/resources/roles/records', ['values' => ['name' => 'Editor', 'permissions' => ['posts.view', 'billing.refund']]])
            ->assertCreated()->assertJsonPath('values.permissions', ['posts.view', 'billing.refund']);
        $this->postJson('/kabinet/resources/roles/records', ['values' => ['name' => 'Pilot', 'permissions' => ['planes.fly']]])
            ->assertUnprocessable()->assertJsonPath('errors.permissions.0', 'The Permissions field must be a list of the options.');
    }

    public function test_roles_are_given_through_the_user_s_role_ids(): void
    {
        $editor = Role::query()->create(['name' => 'Editor', 'permissions' => ['posts.view']]);
        $bob = $this->user('bob@example.test');

        $bob->forceFill(['role_ids' => [(string) $editor->id]])->save();

        $this->assertSame([(string) $editor->id], $bob->fresh()->role_ids);
        $this->assertSame(['posts.view'], Role::permissionsOf((string) $bob->id));
    }

    public function test_the_command_makes_a_user_a_super_admin(): void
    {
        $ann = $this->user();

        $this->artisan(SuperAdmin::class, ['email' => $ann->email])->assertSuccessful();
        $this->artisan(SuperAdmin::class, ['email' => 'nobody@example.test'])->assertFailed();

        $this->assertSame([Rbac::ALL], Role::permissionsOf((string) $ann->id));
    }

    public function test_the_command_makes_an_existing_super_admin_role_grant_everything(): void
    {
        Role::query()->create(['name' => SuperAdmin::ROLE, 'permissions' => ['posts.view']]);
        $ann = $this->user();

        $this->artisan(SuperAdmin::class, ['email' => $ann->email])->assertSuccessful();

        $this->assertSame([Rbac::ALL], Role::permissionsOf((string) $ann->id));
    }

    public function test_the_command_needs_an_eloquent_user_provider(): void
    {
        $this->app['config']->set('auth.providers.users', ['driver' => 'database', 'table' => 'users']);

        $this->artisan(SuperAdmin::class, ['email' => 'ann@example.test'])
            ->expectsOutputToContain('is not an Eloquent one')
            ->assertFailed();
    }

    public function test_the_panel_s_own_users_are_a_config_switch(): void
    {
        $this->app['config']->set('kabinet.users', 'kabinet');
        $this->app['config']->set('auth.guards', ['web' => ['driver' => 'session', 'provider' => 'users']]);

        // In an app every provider registers before any boots; on a booted app `register` boots it at once.
        $this->app->register(RbacServiceProvider::class, force: true);
        $this->app->register(KabinetServiceProvider::class, force: true);

        $this->assertSame(Admin::class, config('auth.providers.kabinet.model'));
        $this->assertSame('kabinet', config('auth.guards.kabinet.provider'));
    }

    public function test_the_panel_s_own_admins(): void
    {
        $this->app['config']->set('auth.providers.kabinet', ['driver' => 'eloquent', 'model' => Admin::class]);
        $this->app['config']->set('auth.guards.kabinet.provider', 'kabinet');

        $this->artisan(SuperAdmin::class, ['email' => 'root@example.test'])
            ->expectsQuestion('Password (8+ characters)', 'long enough')
            ->expectsQuestion('Name', 'Root')
            ->assertSuccessful();
        $root = Admin::query()->where('email', 'root@example.test')->sole();
        $this->assertTrue(Hash::check('long enough', $root->password));

        $this->postJson('/kabinet/login', ['email' => 'root@example.test', 'password' => 'long enough'])->assertOk();
        $this->assertSame([], User::query()->pluck('id')->all());

        $created = $this->postJson('/kabinet/resources/admins/records', ['values' => [
            'name' => 'Ann', 'email' => 'ann@example.test', 'password' => 'secret12', 'role_ids' => [],
        ]])->assertCreated()->assertJsonPath('values.password', null);
        $ann = Admin::query()->findOrFail($created->json('id'));
        $this->patchJson('/kabinet/resources/admins/records/'.$ann->id, ['values' => ['name' => 'Ann B', 'password' => null]])->assertOk();
        $this->assertTrue(Hash::check('secret12', $ann->fresh()->password));
    }

    public function test_a_user_s_form_shows_their_roles(): void
    {
        $editor = Role::query()->create(['name' => 'Editor', 'permissions' => ['posts.view']]);
        $bob = $this->holding(['posts.view'], $this->user('bob@example.test'));
        $this->signIn($this->holding([Rbac::ALL]));
        $admin = Admin::query()->create(['name' => 'Bob', 'email' => 'bob@example.test', 'password' => 'secret12', 'role_ids' => [(string) $editor->id]]);

        $this->getJson('/kabinet/resources/admins/records/'.$admin->id)->assertOk()->assertJsonPath('values.role_ids', [(string) $editor->id]);
        // Not appended to every serialization of the app's users: only the panel reads it.
        $this->assertArrayNotHasKey('role_ids', $bob->toArray());
    }

    public function test_one_may_grant_only_what_one_holds(): void
    {
        $super = Role::query()->create(['name' => SuperAdmin::ROLE, 'permissions' => [Rbac::ALL]]);
        $viewer = Role::query()->create(['name' => 'Viewer', 'permissions' => ['posts.view']]);
        $this->signIn($this->holding(['roles.view', 'roles.create', 'roles.update', 'admins.view', 'admins.update', 'posts.view']));
        $own = Role::query()->where('name', 'Role 3')->sole();

        $this->patchJson('/kabinet/resources/roles/records/'.$own->id, ['values' => ['permissions' => [...$own->permissions, Rbac::ALL]]])
            ->assertUnprocessable()->assertJsonPath('errors.permissions.0', 'You may only grant permissions you hold.');
        $this->postJson('/kabinet/resources/roles/records', ['values' => ['name' => 'Deleter', 'permissions' => ['posts.delete']]])->assertUnprocessable();
        $this->postJson('/kabinet/resources/roles/records', ['values' => ['name' => 'Reader', 'permissions' => ['posts.view']]])->assertCreated();
        // What a role already grants may stay, though the editor doesn't hold it.
        $this->patchJson('/kabinet/resources/roles/records/'.$super->id, ['values' => ['name' => 'Root', 'permissions' => [Rbac::ALL]]])->assertOk();

        $admin = Admin::query()->create(['name' => 'Bob', 'email' => 'bob@example.test', 'password' => 'secret12']);
        $admin->forceFill(['role_ids' => [(string) $super->id]])->save();
        $this->patchJson('/kabinet/resources/admins/records/'.$admin->id, ['values' => ['role_ids' => []]])
            ->assertUnprocessable()->assertJsonPath('errors.role_ids.0', 'You may only give or take roles whose permissions you hold.');
        $this->patchJson('/kabinet/resources/admins/records/'.$admin->id, ['values' => ['role_ids' => [(string) $super->id, (string) $viewer->id]]])->assertOk();
        $this->assertSame([(string) $super->id, (string) $viewer->id], $admin->fresh()->role_ids);
    }

    public function test_force_deleting_a_trashed_user_drops_their_roles(): void
    {
        Schema::table('users', fn (Blueprint $table) => $table->softDeletes());
        $editor = Role::query()->create(['name' => 'Editor', 'permissions' => ['posts.view']]);
        $user = TrashableUser::query()->create(['name' => 'Bob', 'email' => 'bob@example.test', 'password' => 'x']);
        $user->forceFill(['role_ids' => [(string) $editor->id]])->save();

        $user->delete();
        $this->assertSame(1, DB::table(Role::USERS)->count());
        $user->forceDelete();
        $this->assertSame(0, DB::table(Role::USERS)->count());
    }

    public function test_a_queued_run_of_the_panel_s_own_admin_closes(): void
    {
        $this->app['config']->set('auth.providers.kabinet', ['driver' => 'eloquent', 'model' => Admin::class]);
        $this->app['config']->set('auth.guards.kabinet.provider', 'kabinet');
        $admin = Admin::query()->create(['name' => 'Root', 'email' => 'root@example.test', 'password' => 'secret12']);
        $run = Run::query()->create(['user_id' => (string) $admin->id, 'resource' => 'posts', 'action' => 'archive', 'status' => Run::QUEUED, 'total' => 0]);

        RunAction::complete($run->id, 'Archive');

        $this->assertSame(Run::COMPLETED, $run->fresh()->status);
        $this->assertSame('Archive finished', StoredNotification::of($admin)->sole()->data['title']);
    }

    public function test_a_password_is_kept_as_typed_as_sign_in_takes_it(): void
    {
        $this->app['config']->set('auth.providers.kabinet', ['driver' => 'eloquent', 'model' => Admin::class]);
        $this->app['config']->set('auth.guards.kabinet.provider', 'kabinet');
        $this->actingAs($this->holdingAdmin([Rbac::ALL]), 'kabinet');

        $this->postJson('/kabinet/resources/admins/records', ['values' => [
            'name' => 'Ann', 'email' => 'ann@example.test', 'password' => ' padded secret ', 'role_ids' => [],
        ]])->assertCreated();

        $this->assertTrue(Hash::check(' padded secret ', Admin::query()->where('email', 'ann@example.test')->value('password')));
    }

    /** @param  list<string>  $permissions */
    private function holdingAdmin(array $permissions): Admin
    {
        return $this->holding($permissions, Admin::query()->create(['name' => 'Root', 'email' => 'root@example.test', 'password' => 'secret12']));
    }

    public function test_a_module_s_permission_checks_by_name(): void
    {
        $ann = $this->holding(['billing.refund']);
        $this->app->make(Panel::class);

        $this->assertTrue(Rbac::current()->allows($ann, 'billing.refund'));
        $this->assertFalse(Rbac::current()->allows($ann, 'billing.void'));
        $this->assertInstanceOf(Catalog::class, Rbac::current()->catalog());
    }
}

final class TrashableUser extends Model
{
    use HasRoles, SoftDeletes;

    public $timestamps = false;

    protected $table = 'users';

    protected $guarded = [];
}
