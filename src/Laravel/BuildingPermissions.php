<?php

namespace Kabinet\Rbac\Laravel;

use Kabinet\Rbac\Catalog;

/**
 * Dispatched while `kabinet/rbac` lists every permission there is (the roles form): listeners add their module's.
 *
 *     Event::listen(fn (BuildingPermissions $event) => $event->catalog->add('Billing', ['billing.refund' => 'Refund']));
 */
final class BuildingPermissions
{
    public function __construct(public readonly Catalog $catalog) {}
}
