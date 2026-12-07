# PassAway

> **⚠️ Personal project, not independently audited.** PassAway is a portfolio piece: a password
> manager I built for my own use. Its security has not been reviewed by an independent auditor,
> the version is 0.1, and there are no store releases (Chrome Web Store, Google Play).
> Do not use it for real passwords unless you have reviewed the code yourself.
>
> **⚠️ Личный проект, независимая проверка безопасности не проводилась.** Это портфолио:
> менеджер паролей для собственного использования, версия 0.1, в магазинах приложений не
> публикуется. Не храните в нём настоящие пароли, если сами не проверили код.

**In English:** an end-to-end encrypted password manager for Windows (Tauri + React), Android
(Kotlin/Compose) and Chrome (MV3), with a shared Rust core (Argon2id, XChaCha20-Poly1305,
BIP39 recovery kit, TOTP, passkeys) and sync through your own Firebase project — no server of its own.

Личный менеджер паролей для **Windows, Android и Chrome** с end-to-end
шифрованием и синхронизацией через ваш собственный проект Firebase — без
своего сервера. Полное техническое задание: [ТЗ.md](ТЗ.md), решения и
отступления: [docs/DECISIONS.md](docs/DECISIONS.md).

## Что внутри

| Часть | Путь | Что делает |
|---|---|---|
| Ядро (Rust) | `core/` | Argon2id, XChaCha20-Poly1305, envelope-обёртки ключа, recovery kit (BIP39), padding, хранилище, синхронизация с Firestore, конфликты, импорт (Bitwarden/Chrome/KeePass), TOTP, сопоставление сайтов по eTLD+1, passkeys (ES256) |
| Windows | `apps/desktop/` | Tauri + React: профили аккаунтов, DPAPI быстрый вход, автоблокировка, буфер обмена с очисткой и исключением из истории, автоввод по Ctrl+Alt+\\, синхронизация, импорт/экспорт |
| Chrome | `apps/extension/` | MV3: автозаполнение с защитой от clickjacking, passkeys, TOTP, синхронизация (ядро в wasm, `core-wasm/`) |
| Android | `apps/android/` | Kotlin/Compose: биометрия через Android Keystore, AutofillService, провайдер passkeys (Credential Manager), синхронизация (ядро через UniFFI, `core-ffi/`) |
| Firestore | `firestore/` | Правила безопасности и их тесты |

## Установка

**Windows** — установщик `target\release\bundle\nsis\PassAway_0.1.0_x64-setup.exe`
(или `...\msi\PassAway_0.1.0_x64_en-US.msi`). Уже существующее хранилище из
`%APPDATA%\com.passaway.desktop\vault` открывается как есть.

**Chrome** — `chrome://extensions` → включить «Режим разработчика» → «Загрузить
распакованное» → папка `apps/extension/dist`.

**Android** — см. [docs/ANDROID.md](docs/ANDROID.md).

**Синхронизация** — один раз создать проект Firebase: [docs/SYNC-SETUP.md](docs/SYNC-SETUP.md).
Без синхронизации каждое приложение работает как локальный менеджер паролей.

## Сборка

```powershell
# ядро и все Rust-крейты
cargo test --workspace

# Windows-приложение (из Bash/cmd; в PowerShell `--` съедается)
cd apps/desktop && npm ci && npm run tauri build

# расширение
cd apps/extension && npm ci && npm run wasm && npm run build

# Android (нужны Android SDK, NDK 27.3, cargo-ndk, JDK 17+)
cd apps/android && ./gradlew assembleDebug
```

## Тесты

| Команда | Что проверяет |
|---|---|
| `cargo test --workspace` | крипто, хранилище, синхронизация (фейковый Firestore), импорт, passkeys, TOTP, профили десктопа, OAuth loopback |
| `cd firestore && npm test` | правила Firestore в эмуляторе |
| `firebase emulators:exec --only auth,firestore "cargo test -p passaway-core --test firestore_emulator -- --ignored"` (из `firestore/`) | синхронизация двух устройств через настоящий REST |
| `wasm-pack test --node --release core-wasm` | ядро в wasm, CSPRNG = `crypto.getRandomValues` |
| `cd apps/extension && node test/e2e.mjs` | расширение в Chromium: автозаполнение, оверлей-атака, passkeys с проверкой подписи |
| `node apps/extension/test/cross-client-sync.mjs` | десктоп и расширение синхронизируют один аккаунт (нужны эмуляторы) |
| `node apps/extension/test/desktop-legacy-vault.mjs <vault> <password>` | хранилище Phase 1 открывается новой версией |

Эмуляторы Firebase используют порты **8085** (Firestore) и **9099** (Auth).
