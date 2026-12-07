<?php

namespace Kabinet\Rbac\Laravel;

use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Notifications\Notifiable;
use Illuminate\Support\Facades\Hash;

/** A user of the panel's own (`kabinet.users` = `kabinet`), apart from the app's users. */
final class Admin extends Authenticatable
{
    // Notifiable: a queued action notifies whoever started it when it closes.
    use HasRoles, Notifiable;

    protected $table = 'kabinet_users';

    protected $guarded = [];

    protected $hidden = ['password', 'remember_token'];

    /** Hashed here, whoever sets it; blank keeps the one there is (the form's `Password` field sends null for that). */
    public function setPasswordAttribute(?string $password): void
    {
        if ($password === null || $password === '') {
            return;
        }
        $this->attributes['password'] = password_get_info($password)['algo'] === null ? Hash::make($password) : $password;
    }
}
