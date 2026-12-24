<?php

namespace Jszd\SecretEntry\Infolists\Components;

use Closure;
use Filament\Actions\Action;
use Filament\Facades\Filament;
use Filament\Forms\Components\TextInput;
use Filament\Forms\View\FormsIconAlias;
use Filament\Infolists\Components\Entry;
use Filament\Schemas\Schema;
use Filament\Support\Components\Attributes\Exposed;
use Filament\Support\Components\Contracts\HasEmbeddedView;
use Filament\Support\Concerns\CanBeCopied;
use Filament\Support\Concerns\CanWrap;
use Filament\Support\Concerns\HasFontFamily;
use Filament\Support\Enums\FontFamily;
use Filament\Support\Enums\TextSize;
use Filament\Support\Icons\Heroicon;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\HtmlString;
use Illuminate\Support\Js;
use Illuminate\Validation\ValidationException;
use Livewire\Attributes\Renderless;
use Stringable;

/**
 * Displays sensitive text content with configurable masking, reveal behavior, and copy controls.
 */
class SecretEntry extends Entry implements HasEmbeddedView
{
    use CanBeCopied;
    use CanWrap;
    use HasFontFamily;

    protected string | Closure $maskingCharacter = '●';

    protected ?int $maskLength = null;

    protected int | null | Closure $hideAfter = null;

    protected string | null | Closure | TextSize $size = null;

    protected string | bool | Closure | null $revealAuthorization = null;

    protected ?Closure $formatStateUsing = null;

    protected bool | Closure $requiresPasswordConfirmation = false;

    protected function setUp(): void
    {
        parent::setUp();

        $this->registerActions([
            Action::make('confirmSecretPassword')
                ->modalHeading(__('filament-panels::auth/pages/edit-profile.form.current_password.label'))
                ->schema(fn (): array => [
                    TextInput::make('password')->label(__('filament-panels::auth/pages/edit-profile.form.current_password.label'))
                        ->password()->required()->currentPassword(guard: Filament::getAuthGuard()),
                ])
                ->beforeFormValidated(function (): void {
                    $user = auth(Filament::getAuthGuard())->user();
                    if (! $user || ! request()->hasSession() || ! $this->canRetrieveSecret() || ! $this->evaluate($this->requiresPasswordConfirmation)) {
                        throw ValidationException::withMessages(['password' => __('auth.failed')]);
                    }

                    $key = $this->passwordConfirmationRateLimitKey();
                    if (RateLimiter::tooManyAttempts($key, 5)) {
                        throw ValidationException::withMessages(['password' => __('auth.throttle', ['seconds' => RateLimiter::availableIn($key), 'minutes' => 1])]);
                    }
                    RateLimiter::hit($key, 60);
                })
                ->action(function (array $arguments): void {
                    if (! request()->hasSession() || ! auth(Filament::getAuthGuard())->check() || ! $this->canRetrieveSecret() || ! $this->evaluate($this->requiresPasswordConfirmation)) {
                        return;
                    }

                    RateLimiter::clear($this->passwordConfirmationRateLimitKey());
                    request()->session()->put('auth.password_confirmed_at', time());
                    $this->getLivewire()->dispatch('secret-password-confirmed', key: $this->getKey(), token: $arguments['token'] ?? null);
                }),
        ]);
    }

    protected function passwordConfirmationRateLimitKey(): string
    {
        $user = auth(Filament::getAuthGuard())->user();

        return 'secret-entry-confirm:' . hash('sha256', Filament::getAuthGuard() . '|' . $user->getAuthIdentifier());
    }

    #[Exposed]
    #[Renderless]
    public function needsPasswordConfirmation(): bool
    {
        return $this->canRetrieveSecret() && ! $this->hasConfirmedPassword() && $this->evaluate($this->requiresPasswordConfirmation) && request()->hasSession() && auth(Filament::getAuthGuard())->check();
    }

    public function passwordConfirmation(bool | Closure $condition = true): static
    {
        $this->requiresPasswordConfirmation = $condition;

        return $this;
    }

    protected function hasConfirmedPassword(): bool
    {
        if (! $this->evaluate($this->requiresPasswordConfirmation)) {
            return true;
        }

        if (! request()->hasSession() || ! auth(Filament::getAuthGuard())->check()) {
            return false;
        }

        $confirmedAt = request()->session()->get('auth.password_confirmed_at');

        return is_numeric($confirmedAt) && (time() - (int) $confirmedAt) <= config('auth.password_timeout', 10800);
    }

    /**
     * Define the callback or value used to determine whether the field may be revealed.
     * When string value is provided, it will be used as a policy name.
     */
    public function authorizeReveal(string | bool | Closure | null $callback): static
    {
        $this->revealAuthorization = $callback;

        return $this;
    }

    #[Exposed]
    #[Renderless]
    public function retrieveSecret(): ?string
    {
        return $this->canRetrieveSecret() && $this->hasConfirmedPassword() ? $this->stringifySecret($this->getConstantState(), $this->getRelatedRecord()) : null;
    }

    #[Exposed]
    #[Renderless]
    public function retrieveSecretForDisplay(): ?array
    {
        if (! $this->canRetrieveSecret() || ! $this->hasConfirmedPassword()) {
            return null;
        }

        $state = $this->getConstantState();
        $relatedRecord = $this->getRelatedRecord();

        return ['value' => $this->stringifySecret($state, $relatedRecord), 'html' => $state instanceof HtmlString];
    }

    #[Exposed]
    #[Renderless]
    public function retrieveSecretForCopy(): ?string
    {
        if (! $this->canRetrieveSecret() || ! $this->hasConfirmedPassword() || ! $this->isCopyable(null)) {
            return null;
        }

        $state = $this->getConstantState();
        $relatedRecord = $this->getRelatedRecord();

        return $this->getCopyableState($state, $relatedRecord) ?? $this->stringifySecret($state, $relatedRecord);
    }

    protected function canRetrieveSecret(): bool
    {
        if ($this->isHidden()) {
            return false;
        }

        for ($schema = $this->getContainer(); $schema instanceof Schema; $schema = $schema->getParentComponent()
            ?->getContainer()) {
            if ($schema->isHidden()) {
                return false;
            }
        }

        return $this->isRevealAuthorized($this->getRecord());
    }

    protected function isStringableIterable(mixed $value): bool
    {
        return (
            is_array($value) && array_all($value, fn ($item): bool => $this->isString($item))
        ) || (
            $value instanceof Collection && $value->filter(fn ($item): bool => ! $this->isString($item))->isEmpty()
        );
    }

    protected function isString(mixed $value): bool
    {
        return is_string($value)
            || $value instanceof Stringable && ! $value instanceof Collection;
    }

    protected function stringifySecret(mixed $state, ?Model $relatedRecord): ?string
    {
        $state = $this->evaluate($this->formatStateUsing ?? $state, [
            'state' => $state,
            'relatedRecord' => $relatedRecord,
        ]);

        if (! (empty($state) || $this->isString($state) || $this->isStringableIterable($state))) {
            return null;
        }

        if (empty($state)) {
            return null;
        }

        if (is_array($state) || $state instanceof Collection) {
            return collect($state)->map(fn ($item): string => (string) $item)->implode(', ');
        }

        return (string) $state;
    }

    protected function isRevealAuthorized(?Model $record): bool
    {
        $authorization = $this->revealAuthorization;

        if ($authorization instanceof Closure) {
            return $this->evaluate($authorization, ['record' => $record]) === true;
        }

        if (is_bool($authorization)) {
            return $authorization;
        }

        if ($authorization === null && ! $record instanceof Model) {
            return true;
        }

        if (! $record instanceof Model) {
            return false;
        }

        $ability = $authorization ?? 'view';
        $policy = Gate::getPolicyFor($record);

        return $policy && method_exists($policy, $ability) && Gate::allows($ability, $record);
    }

    public function maskingCharacter(string | Closure $maskingCharacter = '●'): static
    {
        $this->maskingCharacter = $maskingCharacter;

        return $this;
    }

    public function getMaskingCharacter(mixed $state, ?Model $relatedRecord = null): string
    {
        $char = $this->evaluate($this->maskingCharacter, ['state' => $state, 'relatedRecord' => $relatedRecord]);

        return blank($char) ? '●' : $char;
    }

    public function maskLength(?int $length = 50): static
    {
        $this->maskLength = $length === null ? null : max(0, $length);

        return $this;
    }

    public function hideAfter(int | null | Closure $seconds = null): static
    {
        $this->hideAfter = $seconds;

        return $this;
    }

    public function getHideAfter(mixed $state, ?Model $relatedRecord = null): ?int
    {
        $seconds = $this->evaluate($this->hideAfter, ['state' => $state, 'relatedRecord' => $relatedRecord]);

        return blank($seconds) ? null : (int) $seconds;
    }

    public function size(TextSize | string | Closure | null $size): static
    {
        $this->size = $size;

        return $this;
    }

    public function getSize(mixed $state, ?Model $relatedRecord = null): TextSize | string
    {
        $size = $this->evaluate($this->size, ['state' => $state, 'relatedRecord' => $relatedRecord]);
        if (blank($size)) {
            return TextSize::Small;
        }
        if (is_string($size)) {
            $size = TextSize::tryFrom($size) ?? $size;
        }

        return $size === 'base' ? TextSize::Medium : $size;
    }

    public function formatStateUsing(?Closure $callback): static
    {
        $this->formatStateUsing = $callback;

        return $this;
    }

    public function toEmbeddedHtml(): string
    {
        $state = $this->getState();
        $relatedRecord = $this->getRelatedRecord();
        $attributes = $this->getExtraAttributeBag()->class(['fi-in-text']);

        if ($state === null) {
            $placeholder = $this->getPlaceholder();
            ob_start(); ?>
            <div <?= $attributes->toHtml() ?>>
                <?php if (filled($placeholder)) { ?>
                    <p class="fi-in-placeholder"><?= e($placeholder) ?></p>
                <?php } ?>
            </div>
            <?php return $this->wrapEmbeddedHtml(ob_get_clean());
        }

        $size = $this->getSize($state, $relatedRecord);
        $buttonSize = $size instanceof TextSize ? $size->value : (in_array($size, ['xs', 'sm', 'md', 'lg'], true) ? $size : 'md');
        $fontFamily = $this->getFontFamily($state, $relatedRecord);
        $attributes = $attributes->class([
            'fi-in-text-item',
            'fi-wrapped' => $this->canWrap(),
            ($size instanceof TextSize) ? "fi-size-{$size->value}" : $size,
            ($fontFamily instanceof FontFamily) ? "fi-font-{$fontFamily->value}" : (is_string($fontFamily) ? $fontFamily : ''),
        ]);
        $key = Js::from($this->getKey());
        $maskState = $state instanceof HtmlString
            ? html_entity_decode(strip_tags((string) $state), ENT_QUOTES | ENT_HTML5, 'UTF-8')
            : $state;
        $mask = str_repeat($this->getMaskingCharacter($state, $relatedRecord), $this->maskLength ?? (is_string($maskState) ? mb_strlen($maskState) : 8));
        $maskJs = Js::from($mask);
        $hideAfter = max(0, $this->getHideAfter($state, $relatedRecord) ?? 0) * 1000;
        $copyMessage = Js::from($this->getCopyMessage($state, $relatedRecord));
        $copyDuration = $this->getCopyMessageDuration($state, $relatedRecord);

        $alpine = <<<JS
            {
                value: null, isHtml: false, busy: false, error: false, copying: false, copyStatus: '', timer: null, generation: 0, pending: null,
                async confirm(operation) {
                    if (this.pending) return true;
                    if (!await this.\$wire.callSchemaComponentMethod($key, 'needsPasswordConfirmation')) return false;
                    const token = crypto.randomUUID();
                    this.pending = { operation, token };
                    try {
                        await this.\$wire.mountAction('confirmSecretPassword', { token }, { schemaComponent: $key });
                    } catch (error) {
                        this.pending = null;
                        throw error;
                    }
                    return true;
                },
                resume(event) {
                    if (event.detail.key !== $key || !this.pending || event.detail.token !== this.pending.token) return;
                    const operation = this.pending.operation;
                    this.pending = null;
                    if (operation === 'reveal') this.reveal();
                    else if (operation === 'copy') this.copy();
                },
                hide() {
                    this.generation++;
                    this.pending = null;
                    clearTimeout(this.timer);
                    this.value = null;
                    this.isHtml = false;
                    this.error = false;
                },
                async copy() {
                    if (this.copying) return;
                    this.copying = true;
                    this.copyStatus = '';
                    try {
                        if (await this.confirm('copy')) return false;
                        const value = await this.\$wire.callSchemaComponentMethod($key, 'retrieveSecretForCopy');
                        if (typeof value !== 'string') {
                            if (await this.confirm('copy')) return false;
                            throw new Error();
                        }
                        await navigator.clipboard.writeText(value);
                        this.copyStatus = 'success';
                        return true;
                    } catch (error) {
                        this.copyStatus = 'failure';
                        return false;
                    } finally {
                        this.copying = false;
                    }
                },
                async reveal() {
                    if (this.busy) return;
                    this.busy = true;
                    this.error = false;
                    const generation = this.generation;
                    try {
                        if (await this.confirm('reveal')) return;
                        const result = await this.\$wire.callSchemaComponentMethod($key, 'retrieveSecretForDisplay');
                        if (generation !== this.generation) return;
                        if (!result || typeof result.value !== 'string' || typeof result.html !== 'boolean') {
                            if (await this.confirm('reveal')) return;
                            throw new Error();
                        }
                        this.isHtml = result.html;
                        this.value = result.value;
                        if ({$hideAfter} > 0) this.timer = setTimeout(() => this.hide(), $hideAfter);
                    } catch (error) {
                        if (generation === this.generation) this.error = true;
                    } finally {
                        this.busy = false;
                    }
                }
            }
            JS;
        ob_start(); ?>
        <div <?= $attributes->toHtml() ?> x-data="<?= e($alpine) ?>" x-on:secret-password-confirmed.window="resume($event)" x-on:modal-closed.window="if ($event.detail.id.startsWith('fi-' + $wire.$id + '-action-')) pending = null">
            <div
                style="display: inline-flex; align-items: center;<?= $this->canWrap() ? ' max-width: 100%; min-width: 0;' : '' ?>">
                <span<?= $this->canWrap() ? ' style="min-width: 0; overflow-wrap: anywhere;"' : '' ?>>
                    <span x-show="!isHtml"
                          x-text="<?= e("value === null ? {$maskJs} : value") ?>"><?= e($mask) ?></span>
                    <span x-show="isHtml" x-cloak x-html="isHtml ? value : ''"></span>
                </span>
                <?php if ($this->canRetrieveSecret()) { ?>
                    <span style="display: inline-flex; flex: none; align-items: center;">
                        <?= Blade::render('<x-filament::icon-button style="margin: 0; flex: none;" color="gray" :size="$size" :icon="$icon" :icon-alias="$alias" :label="$label" x-show="value === null" x-on:click="reveal()" x-bind:disabled="busy" />', ['size' => $buttonSize, 'icon' => Heroicon::Eye, 'alias' => FormsIconAlias::COMPONENTS_TEXT_INPUT_ACTIONS_SHOW_PASSWORD, 'label' => __('filament-infolist-secret-entry::messages.reveal')]) ?>
                        <?= Blade::render('<x-filament::icon-button style="margin: 0; flex: none;" color="gray" :size="$size" :icon="$icon" :icon-alias="$alias" :label="$label" x-show="value !== null" x-cloak x-on:click="hide()" />', ['size' => $buttonSize, 'icon' => Heroicon::EyeSlash, 'alias' => FormsIconAlias::COMPONENTS_TEXT_INPUT_ACTIONS_HIDE_PASSWORD, 'label' => __('filament-infolist-secret-entry::messages.hide')]) ?>
                        <span x-show="error" x-cloak
                              role="alert"><?= e(__('filament-infolist-secret-entry::messages.reveal_error')) ?></span>
                        <?php if ($this->isCopyable(null)) { ?>
                            <?= Blade::render('<x-filament::icon-button style="margin: 0; flex: none;" color="gray" :size="$size" :icon="$icon" :icon-alias="$alias" :label="$label" x-on:click="' . e("if (await copy()) \$tooltip({$copyMessage}, { theme: \$store.theme, timeout: {$copyDuration} })") . '" x-bind:disabled="copying" />', ['size' => $buttonSize, 'icon' => Heroicon::ClipboardDocumentList, 'alias' => FormsIconAlias::COMPONENTS_TEXT_INPUT_ACTIONS_COPY, 'label' => null]) ?>
                            <span
                                style="position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;"
                                x-show="copyStatus === 'success'" x-cloak
                                role="status"><?= e($copyMessage) ?></span>
                            <span x-show="copyStatus === 'failure'" x-cloak
                                  role="alert"><?= e(__('filament-infolist-secret-entry::messages.copy_error')) ?></span>
                        <?php } ?>
                    </span>
                <?php } ?>
            </div>
        </div>
        <?php return $this->wrapEmbeddedHtml(ob_get_clean());
    }
}
