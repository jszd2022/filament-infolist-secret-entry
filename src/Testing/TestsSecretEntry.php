<?php

namespace Jszd\SecretEntry\Testing;

use Livewire\Features\SupportTesting\Testable;

class TestsSecretEntry
{
    public static function assertCannotRetrieveSecret(Testable $component, string $key): Testable
    {
        return $component->call('callSchemaComponentMethod', $key, 'retrieveSecret')
            ->assertOk()
            ->assertReturned(null);
    }
}
