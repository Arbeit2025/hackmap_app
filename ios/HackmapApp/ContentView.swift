//
//  ContentView.swift
//  HackmapApp
//
//  Copyright © 2026 Arbeit. All rights reserved.
//

import SwiftUI

struct ContentView: View {
    @StateObject private var webState = WebViewState()

    // The site's own background colour (#0b1020): dark, but not pure black.
    private let background = Color(red: 0.043, green: 0.063, blue: 0.125)
    private let accent = Color(red: 1.0, green: 0.365, blue: 0.365)

    var body: some View {
        ZStack {
            background.ignoresSafeArea()

            VStack(spacing: 0) {
                header
                content
            }
        }
    }

    private var header: some View {
        HStack(spacing: 10) {
            Image(systemName: "shield.lefthalf.filled")
                .foregroundStyle(accent)
            Text("hackmap")
                .font(.headline)
                .foregroundStyle(.white)
            Spacer()
            Button {
                webState.reload()
            } label: {
                Image(systemName: "arrow.clockwise")
                    .foregroundStyle(.white)
            }
            .accessibilityLabel("再読み込み")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(background)
    }

    @ViewBuilder
    private var content: some View {
        ZStack {
            if let message = webState.loadError {
                errorView(message: message)
            } else {
                WebView(state: webState)
                    .ignoresSafeArea(edges: .bottom)

                if webState.isLoading {
                    VStack(spacing: 12) {
                        ProgressView()
                            .tint(.white)
                            .scaleEffect(1.3)
                        Text("読み込み中…")
                            .font(.footnote)
                            .foregroundStyle(Color(white: 0.75))
                    }
                    .padding(24)
                    .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 14))
                }
            }
        }
    }

    private func errorView(message: String) -> some View {
        VStack(spacing: 14) {
            Image(systemName: "wifi.exclamationmark")
                .font(.system(size: 40))
                .foregroundStyle(accent)
            Text("ページを読み込めませんでした")
                .font(.headline)
                .foregroundStyle(.white)
            Text(message)
                .font(.footnote)
                .foregroundStyle(Color(white: 0.7))
                .multilineTextAlignment(.center)
            Button {
                webState.loadInitial()
            } label: {
                Text("再試行")
                    .fontWeight(.semibold)
                    .padding(.horizontal, 22)
                    .padding(.vertical, 10)
            }
            .buttonStyle(.borderedProminent)
            .tint(accent)
        }
        .padding(28)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(background)
    }
}

#Preview {
    ContentView()
}
