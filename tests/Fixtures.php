<?php

namespace Kabinet\Rbac\Tests;

use Kabinet\Action;
use Kabinet\Form\Form;
use Kabinet\Page;
use Kabinet\Resource;
use Kabinet\Table\Table;

final class Order {}

final class Invoice {}

final class Note {}

final class Orders extends Resource
{
    public const MODEL = Order::class;

    public const NAME = 'orders';

    public const LABEL = 'Orders';

    public function form(): Form
    {
        return Form::make([]);
    }

    public function table(): Table
    {
        return Table::make();
    }

    public function actions(): array
    {
        return [
            Action::record('ship', fn () => null)->ability('ship')->label('Ship'),
            Action::record('touch', fn () => null),
        ];
    }
}

final class Invoices extends Resource
{
    public const MODEL = Invoice::class;

    public const NAME = 'invoices';

    public const LABEL = 'Invoices';

    public function form(): Form
    {
        return Form::make([]);
    }

    public function table(): Table
    {
        return Table::make();
    }
}

final class Reports extends Page
{
    public const NAME = 'reports';

    public const LABEL = 'Reports';

    public function layout(): array
    {
        return [];
    }
}
