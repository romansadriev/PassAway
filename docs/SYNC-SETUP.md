# Настройка синхронизации (Firebase) — один раз, ~15 минут

PassAway синхронизируется напрямую с **вашим собственным** проектом Firebase
(бесплатный тариф Spark). Своего сервера нет. В облако попадает только
шифротекст: мастер-пароль, ключи и содержимое записей никогда не покидают
устройства в открытом виде.

Всё ниже делается в браузере под вашим Google-аккаунтом. Значения, которые вы
скопируете (API key, client ID, client secret для Desktop), — **не секреты**:
доступ к данным защищают вход через Google и правила Firestore.

## 1. Проект Firebase

1. <https://console.firebase.google.com> → **Add project** → любое имя,
   например `passaway-roman`. Google Analytics можно отключить.
2. **Build → Firestore Database → Create database** → регион (например `eur3`)
   → режим **production**.
3. **Build → Authentication → Get started → Sign-in method → Google → Enable**,
   укажите support e-mail → **Save**.

## 2. Правила безопасности Firestore

Правила лежат в `firestore/firestore.rules` (покрыты тестами). Загрузите их:

```powershell
cd firestore
firebase login
firebase deploy --only firestore:rules --project <ваш-project-id>
```

Или вставьте содержимое файла в **Firestore → Rules** и нажмите **Publish**.

## 3. Web-приложение (даёт apiKey и projectId)

**Project settings (шестерёнка) → General → Your apps → `</>` (Web)** → любое
имя → **Register app**. Скопируйте `apiKey` и `projectId` из фрагмента
`firebaseConfig`.

## 4. OAuth-клиенты Google

<https://console.cloud.google.com/apis/credentials> (выберите тот же проект).

1. **Web client** уже создан Firebase («Web client (auto created by Google
   Service)»). Его **Client ID** — это `googleWebClientId` (нужен расширению
   Chrome и Android).
   - Для расширения: откройте этот клиент → **Authorized redirect URIs** →
     добавьте `https://<ID-расширения>.chromiumapp.org/` (ID виден на
     `chrome://extensions` после установки расширения).
2. **Create credentials → OAuth client ID → Desktop app** → имя
   `PassAway desktop` → **Create**. **Client ID** и **Client secret** — это
   `googleDesktopClientId` / `googleDesktopClientSecret`.
3. Если Google попросит настроить **OAuth consent screen**: тип *External*,
   добавьте свой e-mail в **Test users** (публиковать приложение не нужно).
4. Android: для входа через Google на телефоне Credential Manager использует тот
   же Web client. Дополнительно создайте **OAuth client ID → Android** с именем
   пакета `com.passaway.android` и SHA-1 release-ключа подписи
   `28:0B:8D:00:81:31:1E:86:39:5A:CA:D4:99:8E:3E:66:99:58:21:39`
   (проверить: `apps/android/gradlew.bat signingReport`, вариант `release`).

## 5. Конфигурация PassAway

Соберите JSON и вставьте в **Настройки → Sync** на каждом устройстве:

```json
{
  "apiKey": "AIza…",
  "projectId": "passaway-roman",
  "googleWebClientId": "1234-web….apps.googleusercontent.com",
  "googleDesktopClientId": "1234-desktop….apps.googleusercontent.com",
  "googleDesktopClientSecret": "GOCSPX-…"
}
```

- **Windows**: Настройки → Sync → вставить → *Save sync settings* → *Sign in
  with Google*. Уже существующее на ПК хранилище подключится к аккаунту и
  загрузится (в зашифрованном виде). Если в аккаунте уже есть хранилище,
  PassAway переключится на него, а записи с ПК можно скопировать кнопкой
  «Copy items».
- **Chrome**: значок PassAway → *Set up sync* → вставить → *Sign in with Google*
  → мастер-пароль того же хранилища.
- **Android**: Настройки → Sync → вставить → *Sign in with Google* →
  мастер-пароль.

## Семья (раздел H ТЗ)

Каждый член семьи входит **своим** Google-аккаунтом — хранилища полностью
раздельные (правила Firestore пускают только владельца). На ПК у каждого
аккаунта свой профиль и свой кэш; быстрый вход через DPAPI отключается сам,
если в одной учётной записи Windows больше одного хранилища.

## App Check (необязательно)

ТЗ предлагает Firebase App Check. Для личного приложения вне Google Play
провайдеры App Check либо недоступны (Play Integrity для sideload-APK,
десктоп), либо платные (reCAPTCHA Enterprise). Доступ и так ограничен входом
через Google и правилами, а сами данные — шифротекст. При желании: Firebase
Console → App Check → зарегистрировать приложения → включить enforcement для
Firestore.
