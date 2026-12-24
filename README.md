# Filament Infolist Secret Entry

[![Latest Version on Packagist](https://img.shields.io/packagist/v/jszd2022/filament-infolist-secret-entry.svg?style=flat-square)](https://packagist.org/packages/jszd2022/filament-infolist-secret-entry)
[![Tests](https://img.shields.io/github/actions/workflow/status/jszd2022/filament-infolist-secret-entry/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jszd2022/filament-infolist-secret-entry/actions/workflows/tests.yml)
[![Code style](https://img.shields.io/github/actions/workflow/status/jszd2022/filament-infolist-secret-entry/fix-code-style.yml?branch=main&label=code%20style&style=flat-square)](https://github.com/jszd2022/filament-infolist-secret-entry/actions/workflows/fix-code-style.yml)
[![Total Downloads](https://img.shields.io/packagist/dt/jszd2022/filament-infolist-secret-entry.svg?style=flat-square)](https://packagist.org/packages/jszd2022/filament-infolist-secret-entry)

A Filament infolist entry for masking sensitive text and revealing or copying it on request. The secret is retrieved through a Livewire request rather than included as visible text in the initial entry markup.

## Requirements

- PHP 8.2 or newer and Filament 5, as declared in `composer.json`. The actual supported PHP and Laravel versions are also constrained by Filament and must be verified before release.

## Installation

After the package is published:

```bash
composer require jszd2022/filament-infolist-secret-entry
```

The entry uses an embedded view; it does not currently have package views, migrations, configuration, or frontend assets to publish.

## Translations

The service provider is discovered automatically and registers the `filament-infolist-secret-entry` translation namespace. Translations are included for English (`en`), German (`de`), Hungarian (`hu`), Romanian (`ro`), Spanish (`es`), French (`fr`), and Italian (`it`). Other locales fall back according to your application's configured fallback locale.

To customize the translations, publish them from your Laravel application's root:

```bash
php artisan vendor:publish --tag=filament-infolist-secret-entry
```

Edit the published `lang/vendor/filament-infolist-secret-entry/{locale}/messages.php` files to override the included translations. To add a locale, copy an existing `messages.php` into a new locale directory at the same path and translate its values. Publishing is optional: you can also create these files manually. Avoid using `--force` when republishing unless you intend to overwrite your changes.

## Usage

Add the entry to a Filament infolist schema:

```php
use Jszd\SecretEntry\Infolists\Components\SecretEntry;

SecretEntry::make('api_key')
    ->authorizeReveal('revealSecret')
    ->passwordConfirmation()
    ->maskingCharacter('●')
    ->maskLength(12)
    ->copyable();
```

`passwordConfirmation()` is optional and disabled by default. When enabled, revealing or copying a secret prompts for the current password using the active Filament guard if the user's password confirmation has expired. Successful confirmation is stored in the Laravel session for the duration configured by `auth.password_timeout` (three hours by default). Confirmation is checked server-side for secret retrieval, including direct Livewire calls, and is rate-limited to five attempts per minute per user and guard. It supplements, but does not replace, `authorizeReveal()`.

The example assumes the record's policy defines `revealSecret`. Without an explicit authorization setting, the entry checks the record policy's `view` ability; with no record, it permits retrieval by default. `authorizeReveal()` also accepts a boolean or a closure. Choose an authorization rule appropriate to your secrets; hiding a value in the interface is not a substitute for access control.

The mask defaults to the length of a string value. Use `maskLength()` to avoid exposing its length. `hideAfter(10)` hides a revealed value after 10 seconds; without a positive delay it stays visible until manually hidden. The entry also supports `wrap()`, `size()`, `fontFamily()`, and Filament's copy options.

Revealed and copied values reach the browser and can be retained by the user or clipboard; hiding them again cannot undo this. Ensure the secret is not exposed elsewhere in the page or Livewire state. Only use trusted `HtmlString` content: it is rendered as HTML when revealed.

## Testing

To check that a Livewire component cannot retrieve a non-empty secret:

```php
use Jszd\SecretEntry\Testing\TestsSecretEntry;
use Livewire\Livewire;

TestsSecretEntry::assertCannotRetrieveSecret(
    Livewire::test(MyInfolist::class),
    'infolist.api_key',
);
```

The second argument is the full Filament schema component key. This checks only that `retrieveSecret` returns `null`; an empty secret can also produce `null`, and this does not test the display or copy endpoints or prove overall security.

To run the package's tests from a development checkout:

```bash
composer test
```

## License

The MIT License. See [LICENSE.md](LICENSE.md).
