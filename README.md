# NoTGUpdate

RootHide tweak that hides Telegram's blocking **"Telegram Update"** screen ("You'll need to update Telegram to the latest version before you can use the app"), so an older Telegram (tested target: 10.12, build 28784) keeps working.

## How it works

The screen is driven only by the server's answer to `help.getAppUpdate` (polled every 12 h, `TelegramCore/Sources/State/AppUpdate.swift`). When that answer is `help.appUpdate` with the blocking flag, `ApplicationContext` presents `TelegramUpdateUI.updateInfoController`.

NoTGUpdate redirects the TL parser for `help.appUpdate` to the parser for `help.noAppUpdate` (same Swift signature `(BufferReader) -> Api.help.AppUpdate?`), so the app always sees "no update". Both parsers are exported from `TelegramCoreFramework`; the real parser used by the TL dispatch table is found at runtime from the exported wrapper's first `bl`.

Nothing else is touched. If Telegram's servers ever stop serving the old API layer, this tweak can't help.

## Build

GitHub Actions (`.github/workflows/build.yml`) builds a RootHide deb on every push to `main`; pushing a `v*` tag also publishes a release.
