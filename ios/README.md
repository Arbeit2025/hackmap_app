# hackmap iOS アプリ

SwiftUI + WKWebView の iPhone 専用アプリです。

- プロジェクト：`HackmapApp.xcodeproj`／スキーム：`HackmapApp`
- Bundle ID：`com.arbeit.hackmap`
- 対象：iOS 17 以上、iPhone 専用（TARGETED_DEVICE_FAMILY = 1）
- 物理 Info.plist（`HackmapApp/Info.plist`／`Info-Debug.plist`）に `UILaunchScreen` と `ITSAppUsesNonExemptEncryption = false` を置く
- 接続先 URL はコード内（`HackmapApp/WebView.swift`）にのみ置く

## 構成

- `HackmapApp.swift`：エントリポイント
- `ContentView.swift`：ヘッダー（タイトル＋リロード）、読み込み中表示、失敗時の再試行画面
- `WebView.swift`：WKWebView ラッパーと読み込み状態の管理
- `Assets.xcassets`：AppIcon（1024 universal、ビルド時に生成）、AccentColor、LaunchBackground

## アイコン生成

```sh
python3 tools/generate_icon.py   # リポジトリルートで実行、Pillow が必要
```

Codemagic のビルドでは最初のステップで自動実行されます。
