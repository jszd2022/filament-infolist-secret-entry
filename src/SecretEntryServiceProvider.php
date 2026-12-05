<?php

declare(strict_types=1);

namespace Jszd\SecretEntry;

use Illuminate\Support\ServiceProvider;

class SecretEntryServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        $this->loadTranslationsFrom(__DIR__ . '/../resources/lang', 'filament-infolist-secret-entry');

        $this->publishes([
            __DIR__ . '/../resources/lang' => $this->app->langPath('vendor/filament-infolist-secret-entry'),
        ], 'filament-infolist-secret-entry');
    }
}
