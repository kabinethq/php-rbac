<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // `kabinet/rbac`'s roles: a name and the permissions it grants (`*` for all).
        Schema::create('kabinet_roles', function (Blueprint $table) {
            $table->id();
            $table->string('name')->unique();
            $table->json('permissions');
            $table->timestamps();
        });
        // Who holds which role. A user's key as the protocol has it, an opaque string: the app's users or the panel's own.
        Schema::create('kabinet_role_user', function (Blueprint $table) {
            $table->foreignId('role_id')->constrained('kabinet_roles')->cascadeOnDelete();
            $table->string('user_id');
            $table->primary(['role_id', 'user_id']);
            $table->index('user_id');
        });
        // The panel's own users (`kabinet.users` = `kabinet`): admins apart from the app's users.
        Schema::create('kabinet_users', function (Blueprint $table) {
            $table->id();
            $table->string('name');
            $table->string('email')->unique();
            $table->string('password');
            $table->rememberToken();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('kabinet_users');
        Schema::dropIfExists('kabinet_role_user');
        Schema::dropIfExists('kabinet_roles');
    }
};
