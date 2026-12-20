# hackmap iOS アプリ

SwiftUI ネイティブの iPhone 専用アプリです。自前サーバーは持たず、公開フィードをアプリが直接取得して表示します。

- プロジェクト：`HackmapApp.xcodeproj`／スキーム：`HackmapApp`
- Bundle ID：`com.arbeit.hackmap`
- 対象：iOS 17 以上、iPhone 専用（TARGETED_DEVICE_FAMILY = 1）
- 物理 Info.plist（`HackmapApp/Info.plist`／`Info-Debug.plist`）に `UILaunchScreen` と `ITSAppUsesNonExemptEncryption = false` を置く
- 通信先は全て https（ATS 例外なし）

## 構成

- `HackmapApp.swift`：エントリポイント
- `ContentView.swift`：画面一式とデータ取得ロジック（フィード定義／パーサ／ジオ解決／集計／MapKit 地図／統計・ランキング・イベント一覧／フィード状態／読み込み中・全滅時エラー画面）
  - 更新は画面右上のリロードボタン（アイコンのみ、読み込み中は無効化＋インジケータ表示）。初回は自動読み込み
- `Assets.xcassets`：AppIcon（1024 universal、レーダー画面風デザイン）、AccentColor、LaunchBackground

## データ取得

- フィード4件（abuse.ch Feodo Tracker CSV／blocklist.de／Emerging Threats Compromised IPs／CINS Army List）を取得し、IPリスト系は等間隔サンプリング（32件/フィード）、重複排除、表示上限100件
- ジオ解決は ipwho.is（https、単件）を同時5件までの並列で最大60件まで
