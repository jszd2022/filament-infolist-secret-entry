<?php

namespace Jszd\SecretEntry\Tests\Feature;

use Filament\Actions\Concerns\InteractsWithActions;
use Filament\Actions\Contracts\HasActions;

use Filament\Schemas\Components\Section;
use Filament\Schemas\Concerns\InteractsWithSchemas;
use Filament\Schemas\Contracts\HasSchemas;
use Filament\Schemas\Schema;
use Filament\Support\Icons\Heroicon;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\HtmlString;
use Jszd\SecretEntry\Infolists\Components\SecretEntry;
use Jszd\SecretEntry\Tests\TestCase;
use Livewire\Component;
use Livewire\Livewire;

class SecretEntryAuthorizationProbe extends SecretEntry
{
    public function checkAuthorization(?Model $record): bool
    {
        return $this->isRevealAuthorized($record);
    }

    public function checkPasswordConfirmation(): bool
    {
        return $this->hasConfirmedPassword();
    }
}

class SomeModel extends Model {}

class User extends \Illuminate\Foundation\Auth\User {}

class SecretEntryTestPolicy
{
    public function view(User $user, SomeModel $record): bool
    {
        return $record->some_relation_id !== 'different';
    }

    public function reveal(User $user, SomeModel $record): bool
    {
        return true;
    }
}

class SecretEntryHarness extends Component implements HasSchemas
{
    use InteractsWithSchemas;

    public string $mode = 'allow';

    public function infolist(Schema $schema): Schema
    {
        $record = new SomeModel;
        $record->some_relation_id = 'some_relation';
        $record->salt = 'distinctive-secret-<>&"';
        $record->url = 'another-secret';
        $record->secret = 's_' . hash('sha256', $record->some_relation_id . $record->salt);
        $record->some_relation = ['name' => 'related-secret'];

        return $schema->record($record)->components([
            SecretEntry::make('secret')->authorizeReveal(fn (): bool => true)->copyable()->size('base'),
            SecretEntry::make('constant')->state('distinctive-secret-<>&')->copyable(),
            SecretEntry::make('empty')->state(null)->placeholder('Empty'),
            Section::make('Protected')->hidden($this->mode === 'ancestor')->schema([
                SecretEntry::make('salt')
                    ->hidden($this->mode === 'hidden')
                    ->authorizeReveal(fn (): bool => $this->mode === 'allow'),
            ]),
            SecretEntry::make('url')->authorizeReveal(fn (): bool => true)->maskLength(4)->wrap()->copyable()->size('lg'),
            SecretEntry::make('active'),
            SecretEntry::make('salt')->key('boolean-allow')->authorizeReveal(true),
            SecretEntry::make('salt')->key('boolean-deny')->authorizeReveal(false),
            SecretEntry::make('salt')->key('policy-allow')->authorizeReveal('reveal'),
            SecretEntry::make('salt')->key('policy-missing')->authorizeReveal('missing'),
            SecretEntry::make('salt')->key('policy-default'),
            SecretEntry::make('salt')->key('constant-source')->constantState('other-secret')->authorizeReveal(true),
            SecretEntry::make('some_relation.name')->key('nested-source')->authorizeReveal(true),
        ]);
    }

    public function render(): string
    {
        return '<div>{{ $this->infolist }}</div>';
    }
}

class SecretEntryWithoutRecordHarness extends Component implements HasSchemas
{
    use InteractsWithSchemas;

    public function infolist(Schema $schema): Schema
    {
        return $schema->components([
            SecretEntry::make('secret')->constantState('recordless-secret'),
            SecretEntry::make('configured')->state(fn (): string => 'configured-secret'),
            SecretEntry::make('denied')->state('denied-secret')->authorizeReveal(false),
            SecretEntry::make('html')->state(fn () => new HtmlString('<strong>html-secret</strong>'))->copyable(),
            SecretEntry::make('html-entities')->state(fn () => new HtmlString('<b>é &amp; &lt;x&gt;</b>')),
            SecretEntry::make('html-fixed')->state(fn () => new HtmlString('<b>fixed-html-secret</b>'))->maskLength(3),
            SecretEntry::make('custom')->state('display-secret')->copyable()->copyableState(fn ($state) => $state . '-copy'),
            SecretEntry::make('custom-denied')->state('denied-copy')->copyable()->copyableState('private-copy')->authorizeReveal(false),
        ]);
    }

    public function render(): string
    {
        return '<div>{{ $this->infolist }}</div>';
    }
}

class SecretEntryDeniedHarness extends Component implements HasSchemas
{
    use InteractsWithSchemas;

    public function infolist(Schema $schema): Schema
    {
        return $schema->components([
            SecretEntry::make('secret')->state('private')->copyable()->copyableState('private-copy')->authorizeReveal(false),
        ]);
    }

    public function render(): string
    {
        return '<div>{{ $this->infolist }}</div>';
    }
}

class SecretEntryConfirmationHarness extends Component implements HasSchemas, HasActions
{
    use InteractsWithActions;
    use InteractsWithSchemas;

    public function boot(): void
    {
        request()->setLaravelSession(session()->driver());
    }


    public function infolist(Schema $schema): Schema
    {
        return $schema->components([
            SecretEntry::make('secret')->state('protected-secret')->copyable()->passwordConfirmation(),
            SecretEntry::make('second')->state('second-secret')->copyable()->passwordConfirmation(),
            SecretEntry::make('denied')->state('protected-secret')->copyable()->passwordConfirmation()->authorizeReveal(false),
            SecretEntry::make('not-copyable')->state('protected-secret')->passwordConfirmation(),
        ]);
    }

    public function render(): string
    {
        return '<div>{{ $this->infolist }}</div>';
    }
}

class SecretEntryTest extends TestCase
{
    public function test_confirmation_cancellation_and_expiry_do_not_release_a_secret(): void
    {
        \Filament\Facades\Filament::setCurrentPanel(\Filament\Panel::make()->id('test'));
        $user = new User;
        $user->id = 789;
        $user->password = Hash::make('correct-password');
        $this->actingAs($user);
        $component = Livewire::test(SecretEntryConfirmationHarness::class);
        $component->call('mountAction', 'confirmSecretPassword', ['token' => 'cancelled'], ['schemaComponent' => 'infolist.secret']);
        $component->call('unmountAction')->assertNotDispatched('secret-password-confirmed');
        $component->call('callSchemaComponentMethod', 'infolist.secret', 'retrieveSecretForDisplay')->assertReturned(null);
        $component->call('mountAction', 'confirmSecretPassword', ['token' => 'second'], ['schemaComponent' => 'infolist.second']);
        $component->set('mountedActions.0.data.password', 'correct-password')->call('callMountedAction')
            ->assertDispatched('secret-password-confirmed', key: 'infolist.second', token: 'second');
        session()->put('auth.password_confirmed_at', time() - config('auth.password_timeout', 10800) - 1);
        $component->call('callSchemaComponentMethod', 'infolist.second', 'retrieveSecretForCopy')->assertReturned(null);
    }

    public function test_confirmation_uses_the_filament_guard(): void
    {
        config()->set('auth.guards.admin', config('auth.guards.web'));
        \Filament\Facades\Filament::setCurrentPanel(\Filament\Panel::make()->id('test')->authGuard('admin'));
        $web = new User;
        $web->id = 111;
        $web->password = Hash::make('web-password');
        $admin = new User;
        $admin->id = 222;
        $admin->password = Hash::make('admin-password');
        $this->actingAs($web, 'web')->actingAs($admin, 'admin');
        $component = Livewire::test(SecretEntryConfirmationHarness::class);
        $component->call('mountAction', 'confirmSecretPassword', ['token' => 'admin'], ['schemaComponent' => 'infolist.secret']);
        $component->set('mountedActions.0.data.password', 'web-password')->call('callMountedAction')->assertHasErrors();
        $component->set('mountedActions.0.data.password', 'admin-password')->call('callMountedAction')->assertHasNoErrors()
            ->assertDispatched('secret-password-confirmed', key: 'infolist.secret', token: 'admin');
    }
    public function test_confirmation_action_validates_password_and_updates_session(): void
    {
        \Filament\Facades\Filament::setCurrentPanel(\Filament\Panel::make()->id('test'));
        $user = new User;
        $user->id = 123;
        $user->password = Hash::make('correct-password');
        $this->actingAs($user);
        $component = Livewire::test(SecretEntryConfirmationHarness::class);
        $component->call('callSchemaComponentMethod', 'infolist.secret', 'needsPasswordConfirmation')->assertReturned(true);
        $component->call('mountAction', 'confirmSecretPassword', ['token' => 'first'], ['schemaComponent' => 'infolist.secret']);
        $component->set('mountedActions.0.data.password', 'wrong');
        $component->call('callMountedAction')->assertHasErrors();
        $this->assertNull(session('auth.password_confirmed_at'));
        $component->set('mountedActions.0.data.password', 'correct-password');
        $component->call('callMountedAction')->assertHasNoErrors()->assertDispatched('secret-password-confirmed', key: 'infolist.secret', token: 'first');
        $this->assertNotNull(session('auth.password_confirmed_at'));
        $component->call('callSchemaComponentMethod', 'infolist.second', 'retrieveSecret')->assertReturned('second-secret');
        $component->call('callSchemaComponentMethod', 'infolist.secret', 'needsPasswordConfirmation')->assertReturned(false);
    }

    public function test_confirmation_action_rate_limits_across_entries(): void
    {
        \Filament\Facades\Filament::setCurrentPanel(\Filament\Panel::make()->id('test'));
        $user = new User;
        $user->id = 456;
        $user->password = Hash::make('correct-password');
        $this->actingAs($user);
        $component = Livewire::test(SecretEntryConfirmationHarness::class);
        for ($i = 0; $i < 5; $i++) {
            $component->call('mountAction', 'confirmSecretPassword', ['token' => (string) $i], ['schemaComponent' => 'infolist.secret']);
            $component->set('mountedActions.0.data.password', 'wrong')->call('callMountedAction')->assertHasErrors();
            $component->call('unmountAction');
        }
        $component->call('mountAction', 'confirmSecretPassword', ['token' => 'other'], ['schemaComponent' => 'infolist.second']);
        $component->set('mountedActions.0.data.password', 'correct-password')->call('callMountedAction')->assertHasErrors();
        $this->assertNull(session('auth.password_confirmed_at'));
        RateLimiter::clear('secret-entry-confirm:' . hash('sha256', 'web|456'));
    }
    public function test_password_confirmation_is_enforced_on_all_retrieval_methods(): void
    {
        \Filament\Facades\Filament::setCurrentPanel(\Filament\Panel::make()->id('test'));
        $this->actingAs(new User);
        $component = Livewire::test(SecretEntryConfirmationHarness::class);
        $this->assertStringContainsString('fi-icon-btn', $component->html());

        foreach (['retrieveSecret', 'retrieveSecretForDisplay', 'retrieveSecretForCopy'] as $method) {
            $component->call('callSchemaComponentMethod', 'infolist.secret', $method)->assertReturned(null);
        }

        $this->withSession(['auth.password_confirmed_at' => time()]);
        $component = Livewire::test(SecretEntryConfirmationHarness::class);
        $component->call('callSchemaComponentMethod', 'infolist.secret', 'retrieveSecret')->assertReturned('protected-secret');
        $component->call('callSchemaComponentMethod', 'infolist.secret', 'retrieveSecretForDisplay')->assertReturned(['value' => 'protected-secret', 'html' => false]);
        $component->call('callSchemaComponentMethod', 'infolist.secret', 'retrieveSecretForCopy')->assertReturned('protected-secret');
        $component->call('callSchemaComponentMethod', 'infolist.denied', 'retrieveSecret')->assertReturned(null);
        $component->call('callSchemaComponentMethod', 'infolist.not-copyable', 'retrieveSecretForCopy')->assertReturned(null);

        $this->withSession(['auth.password_confirmed_at' => time() - config('auth.password_timeout', 10800) - 1]);
        $component = Livewire::test(SecretEntryConfirmationHarness::class);
        foreach (['retrieveSecret', 'retrieveSecretForDisplay', 'retrieveSecretForCopy'] as $method) {
            $component->call('callSchemaComponentMethod', 'infolist.secret', $method)->assertReturned(null);
        }
    }

    public function test_password_confirmation_requires_an_authenticated_user(): void
    {
        \Filament\Facades\Filament::setCurrentPanel(\Filament\Panel::make()->id('test'));
        session()->put('auth.password_confirmed_at', time());
        Livewire::test(SecretEntryConfirmationHarness::class)
            ->call('callSchemaComponentMethod', 'infolist.secret', 'retrieveSecret')->assertReturned(null);
    }

    public function test_password_confirmation_requires_a_session(): void
    {
        $this->actingAs(new User);
        $request = app('request');
        app()->instance('request', \Illuminate\Http\Request::create('/'));

        try {
            $this->assertFalse(SecretEntryAuthorizationProbe::make('secret')->passwordConfirmation()->checkPasswordConfirmation());
        } finally {
            app()->instance('request', $request);
        }
    }
    public function test_package_translations_and_fallback(): void
    {
        app()->setFallbackLocale('en');
        app()->setLocale('nl');

        Livewire::test(SecretEntryWithoutRecordHarness::class)
            ->assertSee('Reveal secret')
            ->assertSee('Hide secret')
            ->assertSee('Unable to reveal secret.')
            ->assertSee('Unable to copy secret.');

        app('translator')->addLines(['messages.reveal' => 'Toon het geheim'], 'nl', 'filament-infolist-secret-entry');

        Livewire::test(SecretEntryWithoutRecordHarness::class)
            ->assertSee('Toon het geheim');
    }

    public function test_included_translations_are_rendered(): void
    {
        $english = require __DIR__ . '/../../resources/lang/en/messages.php';

        foreach (['de', 'hu', 'ro', 'es', 'fr', 'it'] as $locale) {
            $translations = require __DIR__ . "/../../resources/lang/{$locale}/messages.php";
            $this->assertSame(array_keys($english), array_keys($translations));
            app()->setLocale($locale);
            $component = Livewire::test(SecretEntryWithoutRecordHarness::class);

            foreach ($translations as $key => $translation) {
                $this->assertNotSame($english[$key], $translation);
                $component->assertSee($translation);
            }
        }
    }

    public function test_denied_entries_hide_controls_and_return_null(): void
    {
        $component = Livewire::test(SecretEntryDeniedHarness::class);
        $this->assertStringNotContainsString('fi-icon-btn', $component->html());
        $this->assertStringNotContainsString('private', $component->html());

        foreach (['retrieveSecret', 'retrieveSecretForDisplay', 'retrieveSecretForCopy'] as $method) {
            $component->call('callSchemaComponentMethod', 'infolist.secret', $method)->assertOk()->assertReturned(null);
        }
    }

    public function test_trusted_html_and_custom_copy_are_retrieved_only_after_authorization(): void
    {
        $component = Livewire::test(SecretEntryWithoutRecordHarness::class);
        $this->assertStringContainsString('x-html="isHtml ? value :', $component->html());
        $this->assertStringContainsString('x-text=', $component->html());
        foreach (['html-secret', 'display-secret', 'display-secret-copy', 'private-copy'] as $secret) {
            $this->assertStringNotContainsString($secret, $component->html());
            $this->assertStringNotContainsString($secret, json_encode($component->snapshot));
        }

        $component->call('callSchemaComponentMethod', 'infolist.html', 'retrieveSecretForDisplay')
            ->assertReturned(['value' => '<strong>html-secret</strong>', 'html' => true]);
        $component->call('callSchemaComponentMethod', 'infolist.custom', 'retrieveSecretForDisplay')
            ->assertReturned(['value' => 'display-secret', 'html' => false]);
        $component->call('callSchemaComponentMethod', 'infolist.custom', 'retrieveSecretForCopy')
            ->assertReturned('display-secret-copy');
        $component->call('callSchemaComponentMethod', 'infolist.html', 'retrieveSecretForCopy')
            ->assertReturned('<strong>html-secret</strong>');
        Livewire::test(SecretEntryWithoutRecordHarness::class)
            ->call('callSchemaComponentMethod', 'infolist.custom-denied', 'retrieveSecretForCopy')->assertOk()->assertReturned(null);
        Livewire::test(SecretEntryWithoutRecordHarness::class)
            ->call('callSchemaComponentMethod', 'infolist.secret', 'retrieveSecretForCopy')->assertOk()->assertReturned(null);
        foreach (['hidden', 'ancestor'] as $mode) {
            Livewire::test(SecretEntryHarness::class, ['mode' => $mode])
                ->call('callSchemaComponentMethod', 'infolist.salt', 'retrieveSecretForDisplay')->assertReturned(null);
        }
    }

    public function test_authorization_options_and_defaults(): void
    {
        Gate::policy(SomeModel::class, SecretEntryTestPolicy::class);
        $this->actingAs(new User);

        $component = Livewire::test(SecretEntryHarness::class);
        foreach (['boolean-allow', 'policy-allow', 'policy-default'] as $key) {
            $component->call('callSchemaComponentMethod', "infolist.{$key}", 'retrieveSecret')
                ->assertReturned('distinctive-secret-<>&"');
        }

        foreach (['boolean-deny', 'policy-missing'] as $key) {
            Livewire::test(SecretEntryHarness::class)
                ->call('callSchemaComponentMethod', "infolist.{$key}", 'retrieveSecret')
                ->assertOk()->assertReturned(null);
        }

        $this->assertTrue(SecretEntryAuthorizationProbe::make('secret')->checkAuthorization(null));
        $this->assertFalse(SecretEntryAuthorizationProbe::make('secret')->authorizeReveal('view')->checkAuthorization(null));
        $this->assertFalse(SecretEntryAuthorizationProbe::make('secret')->authorizeReveal(false)->checkAuthorization(null));
        $this->assertTrue(SecretEntryAuthorizationProbe::make('secret')->authorizeReveal(fn (?Model $record): bool => $record === null)->checkAuthorization(null));
        $record = new SomeModel;
        $record->some_relation_id = 'different';
        $this->assertFalse(SecretEntryAuthorizationProbe::make('secret')->checkAuthorization($record));
    }

    public function test_initial_markup_and_snapshot_do_not_contain_secret(): void
    {
        $component = Livewire::test(SecretEntryHarness::class);

        $component->assertSee('●●●●●●●●')->assertSee('Empty')->assertDontSee('distinctive-secret');
        $this->assertStringNotContainsString('distinctive-secret', json_encode($component->snapshot));
        $this->assertStringNotContainsString('s_' . hash('sha256', 'some_relationdistinctive-secret-<>&"'), $component->html());
    }

    public function test_controls_use_filament_icons_and_copy_feedback(): void
    {
        $html = Livewire::test(SecretEntryHarness::class)->html();

        $this->assertStringContainsString('fi-icon-btn', $html);
        $this->assertStringContainsString(\Filament\Support\generate_icon_html(Heroicon::Eye)->toHtml(), $html);
        $this->assertStringContainsString(\Filament\Support\generate_icon_html(Heroicon::EyeSlash)->toHtml(), $html);
        $this->assertStringContainsString(\Filament\Support\generate_icon_html(Heroicon::ClipboardDocumentList)->toHtml(), $html);
        $this->assertStringContainsString('aria-label="' . e(__('filament-infolist-secret-entry::messages.reveal')) . '"', $html);
        $this->assertStringContainsString('aria-label="' . e(__('filament-infolist-secret-entry::messages.hide')) . '"', $html);
        $this->assertStringContainsString('if (await copy()) $tooltip(', $html);
        $this->assertStringContainsString('display: inline-flex; align-items: center;', $html);
        $this->assertStringContainsString('position: absolute; width: 1px; height: 1px;', $html);
    }

    public function test_mask_preserves_length_unless_overridden(): void
    {
        $html = Livewire::test(SecretEntryHarness::class)->html();

        $this->assertStringContainsString('>' . str_repeat('●', mb_strlen('distinctive-secret-<>&"')) . '</span>', $html);
        $this->assertStringContainsString('>' . str_repeat('●', 4) . '</span>', $html);
    }

    public function test_html_mask_counts_text_and_decoded_entities(): void
    {
        $component = Livewire::test(SecretEntryWithoutRecordHarness::class);
        $html = $component->html();

        $this->assertStringContainsString('>' . str_repeat('●', mb_strlen('html-secret')) . '</span>', $html);
        $this->assertStringContainsString('>' . str_repeat('●', mb_strlen('é & <x>')) . '</span>', $html);
        $this->assertStringContainsString('>' . str_repeat('●', 3) . '</span>', $html);
        $this->assertStringNotContainsString('html-secret', $html);
        $this->assertStringNotContainsString('html-secret', json_encode($component->snapshot));
    }

    public function test_wrapped_entry_constrains_and_breaks_its_text(): void
    {
        $html = Livewire::test(SecretEntryHarness::class)->html();

        $this->assertStringContainsString('max-width: 100%; min-width: 0;', $html);
        $this->assertStringContainsString('min-width: 0; overflow-wrap: anywhere;', $html);
        $this->assertSame(1, substr_count($html, 'overflow-wrap: anywhere;'));
        $this->assertStringContainsString('display: inline-flex; flex: none; align-items: center;', $html);
        $this->assertStringContainsString('style="margin: 0; flex: none;"', $html);
        $this->assertStringContainsString('fi-icon-btn fi-size-lg', $html);
        $this->assertStringContainsString('fi-icon-btn fi-size-sm', $html);
    }

    public function test_dispatch_authorizes_and_checks_visibility(): void
    {
        $component = Livewire::test(SecretEntryHarness::class);
        $component->call('callSchemaComponentMethod', 'infolist.salt', 'retrieveSecret')->assertReturned('distinctive-secret-<>&"');
        $component->call('callSchemaComponentMethod', 'infolist.url', 'retrieveSecret')->assertReturned('another-secret');
        $component->call('callSchemaComponentMethod', 'infolist.secret', 'retrieveSecret')->assertReturned('s_' . hash('sha256', 'some_relationdistinctive-secret-<>&"'));

        Livewire::test(SecretEntryHarness::class, ['mode' => 'deny'])
            ->call('callSchemaComponentMethod', 'infolist.salt', 'retrieveSecret')
            ->assertOk()->assertReturned(null);

        foreach (['hidden', 'ancestor'] as $mode) {
            Livewire::test(SecretEntryHarness::class, ['mode' => $mode])
                ->call('callSchemaComponentMethod', 'infolist.salt', 'retrieveSecret')
                ->assertReturned(null);
        }

        Livewire::test(SecretEntryHarness::class)->call('callSchemaComponentMethod', 'infolist.constant', 'retrieveSecret')->assertOk()->assertReturned(null);
        Livewire::test(SecretEntryHarness::class)->call('callSchemaComponentMethod', 'infolist.active', 'retrieveSecret')->assertOk()->assertReturned(null);
    }

    public function test_authorized_state_sources_are_resolved(): void
    {
        foreach (['constant-source' => 'other-secret', 'nested-source' => 'related-secret'] as $key => $expected) {
            Livewire::test(SecretEntryHarness::class)
                ->call('callSchemaComponentMethod', "infolist.{$key}", 'retrieveSecret')
                ->assertReturned($expected);
        }

        $component = Livewire::test(SecretEntryWithoutRecordHarness::class);
        $component->assertDontSee('recordless-secret')->assertDontSee('configured-secret');
        $this->assertStringNotContainsString('recordless-secret', json_encode($component->snapshot));
        $this->assertStringNotContainsString('configured-secret', json_encode($component->snapshot));
        $component->call('callSchemaComponentMethod', 'infolist.secret', 'retrieveSecret')->assertReturned('recordless-secret');
        $component->call('callSchemaComponentMethod', 'infolist.configured', 'retrieveSecret')->assertReturned('configured-secret');
        Livewire::test(SecretEntryWithoutRecordHarness::class)
            ->call('callSchemaComponentMethod', 'infolist.denied', 'retrieveSecret')
            ->assertOk()->assertReturned(null);
    }
}
