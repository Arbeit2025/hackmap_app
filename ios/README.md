# hackmap iOS アプリ

SwiftUI ネイティブの iPhone 専用アプリです。自前サーバーは持たず、公開フィードをアプリが直接取得して表示します。

- プロジェクト：`HackmapApp.xcodeproj`／スキーム：`HackmapApp`
- Bundle ID：`com.arbeit.hackmap`
- 対象：iOS 17 以上、iPhone 専用（TARGETED_DEVICE_FAMILY = 1）
- 物理 Info.plist（`HackmapApp/Info.plist`／`Info-Debug.plist`）に `UILaunchScreen` と `ITSAppUsesNonExemptEncryption = false` を置く
- 通信先は全て https（ATS 例外なし）

## 構成

- `HackmapApp.swift`：エントリポイント
- `ContentView.swift`：画面一式とデータ取得ロジック（フィード定義／パーサ／国別IPデータベース照合／集計／MapKit の国別バブル地図／統計・ランキング・イベント一覧／フィード状態／読み込み中・全滅時エラー画面）
  - 更新は画面右上のリロードボタン（アイコンのみ、読み込み中は無効化＋インジケータ表示）と、表示中の60秒ごとの自動更新（`.task(id: scenePhase)`＋`Task.sleep` ループ。バックグラウンドでは止まり、復帰時に最終取得から60秒以上経っていれば即再取得）。初回は自動読み込み
- `Assets.xcassets`：AppIcon（1024 universal、レーダー画面風デザイン）、AccentColor、LaunchBackground

## データ取得

- フィード4件（abuse.ch Feodo Tracker CSV／blocklist.de／Emerging Threats Compromised IPs／CINS Army List）を全件取得し、フィード内重複とフィード間重複を除いて全件集計する（サンプリングや件数上限はしない）
- IP→国の判定は ip-location-db の user-country IPv4 CSV（PDDL、GitHub Releases の latest）を初回起動時にダウンロードして端末内にキャッシュし、IPレンジの二分探索で照合する。IPv6 のイベントは国不明として扱う
- 地図は国別バブル（国の代表座標に件数に応じた円、タップで国名と件数）。代表座標は公開データセット mledoze/countries の cca2 と latlng のみを抜いた小さい表を同梱
- イベント一覧は先頭300件まで表示し、総件数を併記する
- 自動更新はフィード4件のみが対象で、国別IPデータベースは初回取得時のキャッシュ（端末内ファイル＋メモリ上のパース結果）を再利用し、毎回ダウンロードしない。フィードデータは端末にキャッシュしないため、アプリの再起動時は必ず新規取得になる。更新中は前回データを表示したまま裏で取得し、全フィード失敗時は既存表示を維持してフィード状態だけを更新する
