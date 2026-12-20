# hackmap_app

hackmap の iOS アプリ版です。公開中の hackmap 本体を WKWebView で表示する、iPhone 専用の SwiftUI アプリです。

- **iOSアプリ版**：`ios/` フォルダに SwiftUI の Xcode プロジェクト一式（詳細は `ios/README.md`）

## アプリの内容

- hackmap 本体（リアルタイム・サイバー攻撃可視化）をアプリ内で表示
- 読み込み中インジケータ、読み込み失敗時の再試行画面、ヘッダーからのリロードを備える
- 本体サイトと同じ濃紺の背景色を使い、起動直後が真っ白・真っ黒にならないようにしている
- アプリ自体はデータを収集しない（表示先の通信のみ）

## ビルド

- 署名付きビルドと内部 TestFlight への提出は Codemagic（`codemagic.yaml` の `ios-internal-testflight` ワークフロー）で行う。GitHub Actions は使わない
- アプリアイコンはレーダー画面風デザイン（C案）を 1024×1024 PNG で `ios/HackmapApp/Assets.xcassets/AppIcon.appiconset/icon-1024.png` に配置する（角丸は付けない。iOS 側でマスクされる）

© 2026 Arbeit
