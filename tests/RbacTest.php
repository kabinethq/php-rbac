<?php

namespace Kabinet\Rbac\Tests;

use Kabinet\Backend;
use Kabinet\Http\HttpError;
use Kabinet\Kabinet;
use Kabinet\Ports\Access;
use Kabinet\Ports\Events;
use Kabinet\Ports\Files;
use Kabinet\Ports\Notifications;
use Kabinet\Ports\Queries;
use Kabinet\Ports\Queue;
use Kabinet\Ports\Records;
use Kabinet\Ports\Relations;
use Kabinet\Rbac\Catalog;
use Kabinet\Rbac\Permissions;
use Kabinet\Rbac\Rbac;
use Kabinet\Rbac\Store;
use PHPUnit\Framework\TestCase;
use Throwable;

require_once __DIR__.'/Fixtures.php';

final class RbacTest extends TestCase
{
    /** @var array<string, list<string>> permissions by user key */
    private array $roles = [];

    /** @var array<string, list<string>> the abilities the app's policies have, by model */
    private array $policyAbilities = [];

    /** @var array<string, bool> what the policies answer, by ability */
    private array $policyAnswers = [];

    /** @var list<array{string, string, mixed}> the query conditions added */
    private array $wheres = [];

    private Kabinet $kabinet;

    protected function setUp(): void
    {
        $test = $this;
        $records = $this->createStub(Records::class);
        $records->method('softDeletes')->willReturnCallback(fn (string $model) => $model === Invoice::class);
        $records->method('keyName')->willReturn('id');
        $queries = $this->createStub(Queries::class);
        $queries->method('model')->willReturnCallback(fn (object $query) => $query->model);
        $queries->method('where')->willReturnCallback(function (object $query, string $column, string $operator, mixed $value) use ($test) {
            $test->wheres[] = [$column, $operator, $value];
        });
        Backend::use($records, $queries, $this->createStub(Relations::class), new class($test) implements Access
        {
            public function __construct(private readonly RbacTest $test) {}

            public function allows(object $user, string $ability, string|object $subject): bool
            {
                return $this->test->policyAnswer($ability);
            }

            public function denial(object $user, string $ability, object $record): ?string
            {
                return $this->test->policyAnswer($ability) ? null : 'Not yours';
            }

            public function scope(object $user, object $query): object
            {
                $query->scoped = true;

                return $query;
            }

            public function id(object $user): string
            {
                return (string) $user->id;
            }

            public function refusal(Throwable $failure): ?HttpError
            {
                return null;
            }
        }, $this->createStub(Files::class), $this->createStub(Queue::class), $this->createStub(Events::class), $this->createStub(Notifications::class));

        $this->kabinet = (new Kabinet)->resource(Orders::class)->resource(Invoices::class)->page(Reports::class);
        Rbac::enable($this->kabinet, new class($test) implements Store
        {
            public function __construct(private readonly RbacTest $test) {}

            public function permissions(string $userId): array
            {
                return $this->test->rolesOf($userId);
            }

            public function hasPolicy(string $model, string $ability): bool
            {
                return $this->test->hasPolicy($model, $ability);
            }
        });
    }

    public function rolesOf(string $userId): array
    {
        return $this->roles[$userId] ?? [];
    }

    public function hasPolicy(string $model, string $ability): bool
    {
        return in_array($ability, $this->policyAbilities[$model] ?? [], true);
    }

    public function policyAnswer(string $ability): bool
    {
        return $this->policyAnswers[$ability] ?? true;
    }

    private function user(string ...$permissions): object
    {
        $id = (string) (count($this->roles) + 1);
        $this->roles[$id] = $permissions;

        return (object) ['id' => $id];
    }

    public function test_the_catalog_holds_each_resource_s_abilities_its_own_actions_the_pages_and_the_modules(): void
    {
        Rbac::current()->extend(fn (Catalog $catalog) => $catalog->add('Reports', ['reports.export' => 'Export']));

        $this->assertSame([
            ['label' => 'Orders', 'options' => [
                ['value' => 'orders.view', 'label' => 'View'],
                ['value' => 'orders.create', 'label' => 'Create'],
                ['value' => 'orders.update', 'label' => 'Update'],
                ['value' => 'orders.delete', 'label' => 'Delete'],
                // `touch` runs on `update`: no permission of its own.
                ['value' => 'orders.ship', 'label' => 'Ship'],
            ]],
            ['label' => 'Invoices', 'options' => [
                ['value' => 'invoices.view', 'label' => 'View'],
                ['value' => 'invoices.create', 'label' => 'Create'],
                ['value' => 'invoices.update', 'label' => 'Update'],
                ['value' => 'invoices.delete', 'label' => 'Delete'],
                ['value' => 'invoices.restore', 'label' => 'Restore'],
                ['value' => 'invoices.forceDelete', 'label' => 'Delete permanently'],
            ]],
            ['label' => 'Pages', 'options' => [['value' => 'pages.reports', 'label' => 'Reports']]],
            ['label' => 'Reports', 'options' => [['value' => 'reports.export', 'label' => 'Export']]],
        ], self::grouped(Rbac::current()->catalog()->options()));
    }

    /** The options as `[{label, options}]`, by their `group`, for a readable expectation. */
    private static function grouped(array $options): array
    {
        $groups = [];
        foreach ($options as $option) {
            $groups[$option['group']][] = ['value' => $option['value'], 'label' => $option['label']];
        }

        return array_map(fn (string $label, array $options) => ['label' => $label, 'options' => $options], array_keys($groups), $groups);
    }

    public function test_an_ability_needs_its_permission(): void
    {
        $user = $this->user('orders.view', 'orders.ship');
        $access = Backend::access();

        $this->assertTrue($access->allows($user, 'viewAny', Order::class));
        $this->assertTrue($access->allows($user, 'view', new Order));
        $this->assertTrue($access->allows($user, 'ship', new Order));
        $this->assertFalse($access->allows($user, 'update', new Order));
        $this->assertFalse($access->allows($user, 'viewAny', Invoice::class));
        $this->assertSame('Forbidden', $access->denial($user, 'update', new Order));
        $this->assertNull($access->denial($user, 'ship', new Order));
    }

    public function test_where_the_policy_has_the_ability_it_must_agree_too(): void
    {
        $this->policyAbilities[Order::class] = ['update'];
        $this->policyAnswers = ['update' => false, 'view' => false];
        $user = $this->user('orders.view', 'orders.update');
        $access = Backend::access();

        $this->assertFalse($access->allows($user, 'update', new Order));
        $this->assertSame('Not yours', $access->denial($user, 'update', new Order));
        // The policy has no `view`: RBAC alone decides it.
        $this->assertTrue($access->allows($user, 'view', new Order));
    }

    public function test_a_model_no_resource_shows_goes_by_its_policy_alone(): void
    {
        $this->policyAnswers = ['update' => false];
        $user = $this->user();

        $this->assertTrue(Backend::access()->allows($user, 'view', new Note));
        $this->assertFalse(Backend::access()->allows($user, 'update', new Note));
    }

    public function test_all_grants_every_permission(): void
    {
        $user = $this->user(Rbac::ALL);

        $this->assertTrue(Backend::access()->allows($user, 'forceDelete', new Invoice));
        $this->assertTrue(Rbac::current()->allows($user, 'reports.export'));
    }

    public function test_the_scope_is_the_policy_s_all_records_or_none(): void
    {
        $viewer = $this->user('orders.view');

        $all = Backend::access()->scope($viewer, (object) ['model' => Order::class]);
        $this->assertObjectNotHasProperty('scoped', $all);
        $this->assertSame([], $this->wheres);

        Backend::access()->scope($this->user(), (object) ['model' => Order::class]);
        $this->assertSame([['id', '=', null]], $this->wheres);

        $this->policyAbilities[Order::class] = ['scope'];
        $this->assertTrue(Backend::access()->scope($viewer, (object) ['model' => Order::class])->scoped);
    }

    public function test_a_page_needs_its_permission(): void
    {
        $this->assertSame([], $this->kabinet->pageLinks($this->user()));
        $this->assertSame(['reports'], array_column($this->kabinet->pageLinks($this->user('pages.reports')), 'name'));
        $this->expectExceptionObject(new HttpError(403));
        $this->kabinet->getPage('reports', $this->user());
    }

    public function test_the_menu_shows_what_the_user_s_roles_grant(): void
    {
        $this->assertSame([['label' => 'Orders', 'resource' => 'orders']], $this->kabinet->menuFor($this->user('orders.view')));
    }

    public function test_permissions_take_only_the_catalog_s(): void
    {
        $field = Permissions::make('permissions');

        $this->assertNull($field->typeError(['orders.view', 'pages.reports'], null, false));
        $this->assertNull($field->typeError([Rbac::ALL], null, false));
        $this->assertNotNull($field->typeError(['orders.fly'], null, false));
        $this->assertNotNull($field->typeError('orders.view', null, false));
        $this->assertNotNull($field->typeError(['a' => 'orders.view'], null, false));
        $this->assertNotNull($field->typeError(['orders.view', 'orders.view'], null, false));
        $this->assertSame('CheckboxList', $field->schema('roles')['component']);
        $this->assertSame(['value' => Rbac::ALL, 'label' => 'All permissions, present and future', 'group' => 'Everything'], $field->schema('roles')['props']['options'][0]);
    }
}
