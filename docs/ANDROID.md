# PassAway для Android

## Установка готового APK

APK после сборки: `apps/android/app/build/outputs/apk/debug/app-debug.apk`.

1. Скопируйте APK на телефон (или `adb install -r app-debug.apk`).
2. Разрешите установку из этого источника, установите.
3. Откройте PassAway → создайте хранилище или войдите в аккаунт синхронизации.
4. **Настройки → Use PassAway for autofill** → выберите PassAway.
5. **Настройки → Use PassAway for passkeys** (Android 14+) → включите PassAway.
6. По желанию: **Настройки → Biometric unlock**.

## Безопасность на устройстве

- Хранилище и ключи — в приватной папке приложения; резервное копирование
  Android и перенос на другое устройство отключены (данные восстанавливаются
  синхронизацией).
- Биометрия: ключ устройства зашифрован ключом Android Keystore (StrongBox,
  если есть), который работает только после сильной биометрии и
  **аннулируется при добавлении нового отпечатка/лица** — после этого нужен
  мастер-пароль.
- Автоблокировка: при выключении экрана и через 30 с/1 мин/5 мин после ухода
  из приложения.
- Скриншоты экранов хранилища запрещены (release-сборка), поверх окна
  PassAway скрываются оверлеи других приложений, касания под перекрытием
  игнорируются.
- Автозаполнение для сайтов доверяет домену только от браузеров из списка
  Google с проверкой подписи; для приложений — точное совпадение
  `androidapp://имя.пакета`.

## Сборка

Требования: Android SDK (platform 35), NDK `27.3.13750724`, JDK 17+, Rust с
targets `aarch64-linux-android` и `x86_64-linux-android`, `cargo install cargo-ndk`.

```powershell
cd apps/android
./gradlew assembleDebug
```

Gradle сам собирает ядро (`cargo ndk`) и генерирует Kotlin-обёртки (UniFFI).

## Тест с эмулятором Firebase

С эмулятора Android хост-компьютер доступен как `10.0.2.2`. Запустите
эмуляторы Firebase на ПК и в приложении нажмите **Use emulator** в настройках
синхронизации.

## Релизная подпись

Сейчас release-сборка подписывается debug-ключом (личное приложение). Для
собственного ключа:

```powershell
keytool -genkeypair -v -keystore passaway-release.jks -keyalg RSA -keysize 4096 -validity 10000 -alias passaway
```

Добавьте в `app/build.gradle.kts` блок `signingConfigs { create("release") { … } }`
и укажите его в `buildTypes.release`. Храните `.jks` вне репозитория.
