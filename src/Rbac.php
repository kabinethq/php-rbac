<?php

namespace Kabinet\Rbac;

use Closure;
use Kabinet\Backend;
use Kabinet\Page;
use Kabinet\Kabinet;
use Kabinet\Ports\Access;
use Kabinet\Resource;
use Kabinet\Source\Deletes;
use Kabinet\Source\Writes;
use LogicException;
use WeakMap;

/**
 * Roles and permissions in front of the framework's policies. A permission is `{resource}.{ability}`
 * (`orders.view`, `orders.update`, `orders.ship` for an action's own ability) or `pages.{page}`; modules
 * add their own (`extend`). A role grants a set of them, or `*` for all.
 *
 * RBAC decides whether a user may do something at all; the policy, where the app has one for that
 * ability, still decides which records. Without a policy RBAC alone decides, and the user sees all
 * records of a resource they may view.
 */
final class Rbac
{
    /** Who may do anything. */
    public const ALL = '*';

    /** Its text in other languages, keyed by the English: a framework adapter loads them (`lang/uk.json`). */
    public const TRANSLATIONS = __DIR__.'/../lang';

    /** Abilities that need no permission of their own: `viewAny` is `view`'s. */
    private const SAME = ['viewAny' => 'view'];

    private static ?self $current = null;

    /** @var list<Closure(Catalog): void> */
    private array $extensions = [];

    /** @var WeakMap<object, array<string, int>> each user's permissions, read once per user object: once a request */
    private WeakMap $granted;

    /** @var array<string, ?string> the resource guarding a model, by model class */
    private array $resources = [];

    private function __construct(private readonly Kabinet $kabinet, private readonly Store $store)
    {
        $this->granted = new WeakMap;
    }

    /** Puts RBAC in front of the panel's policies and pages. Call it after the panel's last registration. */
    public static function enable(Kabinet $kabinet, Store $store): self
    {
        $rbac = self::$current = new self($kabinet, $store);
        Backend::wrapAccess(fn (Access $policies) => new RbacAccess($rbac, $policies, $store));
        $kabinet->guardPages(fn (object $user, Page $page) => $rbac->allows($user, self::page($page)));

        return $rbac;
    }

    /** RBAC of `panel`, if it is enabled there. */
    public static function of(Kabinet $kabinet): ?self
    {
        return self::$current?->kabinet === $kabinet ? self::$current : null;
    }

    public static function current(): self
    {
        return self::$current ?? throw new LogicException('RBAC is not enabled: call `Rbac::enable()` where the panel is built.');
    }

    /** Whether `user` holds `permission`, such as `orders.update`, through any of their roles. */
    public function allows(object $user, string $permission): bool
    {
        $granted = $this->granted[$user] ??= array_flip($this->store->permissions(Backend::access()->id($user)));

        return isset($granted[self::ALL]) || isset($granted[$permission]);
    }

    /**
     * Adds a module's own permissions to the catalog, such as
     * `fn (Catalog $catalog) => $catalog->add('Reports', ['reports.export' => 'Export'])`.
     *
     * @param  Closure(Catalog): void  $extension
     */
    public function extend(Closure $extension): self
    {
        $this->extensions[] = $extension;

        return $this;
    }

    /** Every permission there is: each resource's, then the pages', then the modules'. */
    public function catalog(): Catalog
    {
        $catalog = new Catalog;
        foreach ($this->kabinet->registeredResources() as $resource) {
            $catalog->add($resource::label(), self::resourcePermissions($resource));
        }
        $pages = $this->kabinet->registeredPages();
        if ($pages !== []) {
            $catalog->add('Pages', array_combine(array_map(self::page(...), $pages), array_map(fn (Page $page) => $page::label(), $pages)));
        }
        foreach ($this->extensions as $extension) {
            $extension($catalog);
        }

        return $catalog;
    }

    /** The permission of `ability` on `model`, or null when no resource shows the model: then only its policy decides. */
    public function permission(string $model, string $ability): ?string
    {
        $resource = $this->resourceOf($model);

        return $resource === null ? null : $resource.'.'.(self::SAME[$ability] ?? $ability);
    }

    /**
     * The resource whose policy subject (`Resource::subject`) `model` is: a model's class, or a custom
     * source's resource class.
     *
     * ponytail: two resources on one model share the first one's permissions, as the policy port is
     * asked about models, not resources.
     */
    private function resourceOf(string $model): ?string
    {
        if (! array_key_exists($model, $this->resources)) {
            $this->resources[$model] = null;
            foreach ($this->kabinet->registeredResources() as $name => $resource) {
                if ($resource->subject() === $model) {
                    $this->resources[$model] = $name;
                    break;
                }
            }
        }

        return $this->resources[$model];
    }

    /** @return array<string, string> */
    private static function resourcePermissions(Resource $resource): array
    {
        $name = $resource::NAME;
        $source = $resource->source();
        // Only what the source can do: a report that only lists has only `view`.
        $permissions = array_filter([
            "{$name}.view" => 'View',
            "{$name}.create" => $source instanceof Writes ? 'Create' : null,
            "{$name}.update" => $source instanceof Writes ? 'Update' : null,
            "{$name}.delete" => $source instanceof Deletes ? 'Delete' : null,
        ]);
        if ($resource->softDeletes()) {
            $permissions["{$name}.restore"] = 'Restore';
            $permissions["{$name}.forceDelete"] = 'Delete permanently';
        }
        foreach ($resource->allActions() as $action) {
            // An action of its own ability (`->ability('ship')`) is a permission of its own; one on `update` is `update`'s.
            $permissions["{$name}.{$action->getAbility()}"] ??= $action->getLabel();
        }
        // `view` already covers what `viewAny` would.
        unset($permissions["{$name}.viewAny"]);

        return $permissions;
    }

    private static function page(Page $page): string
    {
        return 'pages.'.$page::NAME;
    }
}
