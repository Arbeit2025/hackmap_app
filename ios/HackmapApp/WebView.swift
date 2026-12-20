//
//  WebView.swift
//  HackmapApp
//
//  Copyright © 2026 Arbeit. All rights reserved.
//

import SwiftUI
import WebKit

enum HackmapSite {
    // The one service this app exists to display. Kept in code only.
    static let url = URL(string: "https://hackmap-y03v.onrender.com")!
}

final class WebViewState: ObservableObject {
    @Published var isLoading = true
    @Published var loadError: String?
    fileprivate weak var webView: WKWebView?

    func reload() {
        loadError = nil
        if let webView {
            webView.reload()
        }
    }

    func loadInitial() {
        loadError = nil
        webView?.load(URLRequest(url: HackmapSite.url))
    }
}

struct WebView: UIViewRepresentable {
    @ObservedObject var state: WebViewState

    func makeCoordinator() -> Coordinator {
        Coordinator(state: state)
    }

    func makeUIView(context: Context) -> WKWebView {
        let configuration = WKWebViewConfiguration()
        configuration.allowsInlineMediaPlayback = true

        let webView = WKWebView(frame: .zero, configuration: configuration)
        webView.navigationDelegate = context.coordinator
        webView.allowsBackForwardNavigationGestures = true
        webView.isOpaque = false
        // Match the site's own dark navy background so the first paint
        // is never a white or pure-black flash.
        webView.backgroundColor = UIColor(red: 0.043, green: 0.063, blue: 0.125, alpha: 1.0)
        webView.scrollView.backgroundColor = webView.backgroundColor
        state.webView = webView
        webView.load(URLRequest(url: HackmapSite.url))
        return webView
    }

    func updateUIView(_ uiView: WKWebView, context: Context) {}

    final class Coordinator: NSObject, WKNavigationDelegate {
        let state: WebViewState

        init(state: WebViewState) {
            self.state = state
        }

        func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
            state.isLoading = true
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            state.isLoading = false
            state.loadError = nil
        }

        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
            state.isLoading = false
            state.loadError = error.localizedDescription
        }

        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
            state.isLoading = false
            state.loadError = error.localizedDescription
        }
    }
}
