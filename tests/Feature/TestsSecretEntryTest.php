<?php

namespace Jszd\SecretEntry\Tests\Feature;

use Filament\Schemas\Concerns\InteractsWithSchemas;
use Filament\Schemas\Contracts\HasSchemas;
use Filament\Schemas\Schema;
use Jszd\SecretEntry\Infolists\Components\SecretEntry;
use Jszd\SecretEntry\Testing\TestsSecretEntry;
use Livewire\Component;
use Livewire\Livewire;
use PHPUnit\Framework\AssertionFailedError;

class TestsSecretEntryTest extends Component implements HasSchemas
{
    use InteractsWithSchemas;

    public function infolist(Schema $schema): Schema
    {
        return $schema->components([
            SecretEntry::make('denied')->state('secret')->authorizeReveal(false),
            SecretEntry::make('allowed')->state('secret')->authorizeReveal(true),
        ]);
    }

    public function render(): string
    {
        return '<div>{{ $this->infolist }}</div>';
    }
}

it('asserts that a secret cannot be retrieved', function () {
    $component = Livewire::test(TestsSecretEntryTest::class);

    expect(TestsSecretEntry::assertCannotRetrieveSecret($component, 'infolist.denied'))->toBe($component);
});

it('fails when the secret can be retrieved', function () {
    expect(fn () => TestsSecretEntry::assertCannotRetrieveSecret(
        Livewire::test(TestsSecretEntryTest::class),
        'infolist.allowed',
    ))->toThrow(AssertionFailedError::class);
});
