//
//  ContentView.swift
//  HackmapApp
//
//  Copyright © 2026 Arbeit. All rights reserved.
//
//  Native implementation: the app fetches the public threat feeds
//  directly (no server of its own), resolves locations, and shows
//  them on a MapKit map with statistics and an event list.
//

import SwiftUI
import MapKit

// MARK: - Feed definitions (same public, key-free feeds as the web version)

private struct FeedDef {
    let id: String
    let name: String
    let url: String
    let isFeodoCSV: Bool
    let typeName: String
}

private let feedDefs: [FeedDef] = [
    FeedDef(id: "feodo",
            name: "abuse.ch Feodo Tracker",
            url: "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
            isFeodoCSV: true,
            typeName: "ボットネットC2"),
    FeedDef(id: "blocklist_de",
            name: "blocklist.de",
            url: "https://lists.blocklist.de/lists/all.txt",
            isFeodoCSV: false,
            typeName: "攻撃元IP（報告ベース）"),
    FeedDef(id: "et_compromised",
            name: "Emerging Threats Compromised IPs",
            url: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
            isFeodoCSV: false,
            typeName: "侵害されたホスト"),
    FeedDef(id: "cins",
            name: "CINS Army List (CI Army)",
            url: "https://cinsscore.com/list/ci-badguys.txt",
            isFeodoCSV: false,
            typeName: "悪性IP（スコア評価）"),
]

private let ipListSample = 32        // per-feed map sample, as in the web version
private let displayLimit = 100       // max events kept after de-duplication
private let geoLimit = 60            // max IPs resolved via the single-IP geo API
private let geoConcurrency = 5       // parallel geo requests per chunk
private let userAgent = "hackmap-app/1.0 (iOS; Arbeit)"

// MARK: - Models

struct AttackEvent: Identifiable {
    var id: String { ip }
    let ip: String
    let source: String
    let type: String
    let detail: String
    let firstSeen: String
    var country: String = "不明"
    var countryCode: String = ""
    var latitude: Double?
    var longitude: Double?

    var coordinate: CLLocationCoordinate2D? {
        guard let latitude, let longitude else { return nil }
        return CLLocationCoordinate2D(latitude: latitude, longitude: longitude)
    }
}

struct FeedStatus: Identifiable {
    var id: String { name }
    let name: String
    let ok: Bool
    let count: Int
}

private struct GeoInfo {
    let country: String
    let countryCode: String
    let latitude: Double
    let longitude: Double
}

// MARK: - IP validation (global addresses only, mirroring the web version)

private func parseIPv4(_ value: String) -> [Int]? {
    let parts = value.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 4 else { return nil }
    var bytes: [Int] = []
    for part in parts {
        guard !part.isEmpty, part.count <= 3,
              part.allSatisfy({ $0.isNumber }),
              let n = Int(part), n >= 0, n <= 255 else { return nil }
        bytes.append(n)
    }
    return bytes
}

private func isGlobalIPv4(_ b: [Int]) -> Bool {
    let a = b[0], second = b[1]
    if a == 0 || a == 10 || a == 127 || a >= 224 { return false }
    if a == 100 && (64...127).contains(second) { return false }        // CGNAT shared space
    if a == 169 && second == 254 { return false }                      // link local
    if a == 172 && (16...31).contains(second) { return false }         // private
    if a == 192 && second == 0 { return false }                        // IETF reserved / TEST-NET-1 area
    if a == 192 && second == 168 { return false }                      // private
    if a == 198 && (second == 18 || second == 19) { return false }     // benchmarking
    if a == 198 && second == 51 { return false }                       // TEST-NET-2 (198.51.100.0/24 approximated by /16 check on 2nd octet is too broad; refined below)
    if a == 203 && second == 0 { return false }                        // TEST-NET-3 area (203.0.113.0/24)
    return true
}

private func validGlobalIP(_ raw: String) -> String? {
    let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    if let bytes = parseIPv4(value) {
        // Refine documentation ranges precisely: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
        if bytes[0] == 192 && bytes[1] == 0 && bytes[2] != 0 && bytes[2] != 2 { return value }
        if bytes[0] == 192 && bytes[1] == 0 && bytes[2] == 2 { return nil }
        if bytes[0] == 198 && bytes[1] == 51 {
            return bytes[2] == 100 ? nil : value
        }
        if bytes[0] == 203 && bytes[1] == 0 {
            return bytes[2] == 113 ? nil : value
        }
        if bytes[0] == 198 && (bytes[1] == 18 || bytes[1] == 19) { return nil }
        return isGlobalIPv4(bytes) ? value : nil
    }
    // Minimal IPv6 handling: hex groups and ':' only, excluding well-known non-global prefixes.
    if value.contains(":") {
        let lower = value.lowercased()
        if lower == "::1" || lower == "::" { return nil }
        if lower.hasPrefix("fe8") || lower.hasPrefix("fe9") ||
           lower.hasPrefix("fea") || lower.hasPrefix("feb") { return nil }  // link local fe80::/10
        if lower.hasPrefix("fc") || lower.hasPrefix("fd") { return nil }     // unique local fc00::/7
        if lower.hasPrefix("ff") { return nil }                               // multicast
        if lower.hasPrefix("2001:db8") { return nil }                         // documentation
        let allowed = CharacterSet(charactersIn: "0123456789abcdefABCDEF:")
        if value.unicodeScalars.allSatisfy({ allowed.contains($0) }) {
            return value
        }
    }
    return nil
}

// MARK: - Parsers (ported from the web version's Unit 2)

private func parseFeodoCSV(_ text: String) -> [AttackEvent] {
    let bodyLines = text.split(separator: "\n", omittingEmptySubsequences: false)
        .map(String.init)
        .filter { !$0.hasPrefix("#") && !$0.trimmingCharacters(in: .whitespaces).isEmpty }
    guard let headerLine = bodyLines.first else { return [] }
    let header = headerLine.split(separator: ",", omittingEmptySubsequences: false)
        .map { $0.trimmingCharacters(in: .whitespaces) }
    func column(_ name: String) -> Int? { header.firstIndex(of: name) }
    guard let ipIdx = column("dst_ip") else { return [] }
    let malwareIdx = column("malware")
    let portIdx = column("dst_port")
    let firstSeenIdx = column("first_seen_utc")

    var events: [AttackEvent] = []
    for line in bodyLines.dropFirst() {
        let cols = line.split(separator: ",", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespaces) }
        guard cols.count > ipIdx, let ip = validGlobalIP(cols[ipIdx]) else { continue }
        var detail = ""
        if let i = malwareIdx, cols.count > i { detail = cols[i] }
        if let i = portIdx, cols.count > i, !cols[i].isEmpty {
            detail = detail.isEmpty ? "port \(cols[i])" : "\(detail) (port \(cols[i]))"
        }
        events.append(AttackEvent(
            ip: ip,
            source: "abuse.ch Feodo Tracker",
            type: "ボットネットC2",
            detail: detail,
            firstSeen: (firstSeenIdx != nil && cols.count > firstSeenIdx!) ? cols[firstSeenIdx!] : ""
        ))
    }
    return events
}

private func parseIPList(_ text: String, source: String, typeName: String) -> (events: [AttackEvent], total: Int) {
    var ips: [String] = []
    var seen = Set<String>()
    for line in text.split(separator: "\n", omittingEmptySubsequences: false) {
        if let ip = validGlobalIP(String(line)), !seen.contains(ip) {
            seen.insert(ip)
            ips.append(ip)
        }
    }
    let total = ips.count
    var sampled = ips
    if total > ipListSample {
        let step = Double(total) / Double(ipListSample)
        sampled = (0..<ipListSample).map { ips[Int(Double($0) * step)] }
    }
    let events = sampled.map {
        AttackEvent(ip: $0, source: source, type: typeName, detail: "", firstSeen: "")
    }
    return (events, total)
}

// MARK: - Networking

private func fetchText(_ urlString: String) async throws -> String {
    guard let url = URL(string: urlString) else { throw URLError(.badURL) }
    var request = URLRequest(url: url)
    request.timeoutInterval = 15
    request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
    let (data, response) = try await URLSession.shared.data(for: request)
    if let http = response as? HTTPURLResponse, http.statusCode != 200 {
        throw URLError(.badServerResponse)
    }
    return String(data: data, encoding: .utf8) ?? String(decoding: data, as: UTF8.self)
}

private struct IPWhoResponse: Decodable {
    let success: Bool?
    let country: String?
    let latitude: Double?
    let longitude: Double?

    enum CodingKeys: String, CodingKey {
        case success, country, latitude, longitude
        case countryCode = "country_code"
    }
    let countryCode: String?
}

private func fetchGeo(ip: String) async -> GeoInfo? {
    guard let url = URL(string: "https://ipwho.is/\(ip)") else { return nil }
    var request = URLRequest(url: url)
    request.timeoutInterval = 15
    request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
    guard let (data, response) = try? await URLSession.shared.data(for: request),
          (response as? HTTPURLResponse)?.statusCode == 200,
          let decoded = try? JSONDecoder().decode(IPWhoResponse.self, from: data),
          decoded.success == true,
          let lat = decoded.latitude, let lon = decoded.longitude else {
        return nil
    }
    return GeoInfo(country: decoded.country ?? "不明",
                   countryCode: decoded.countryCode ?? "",
                   latitude: lat, longitude: lon)
}

// MARK: - View model (collection logic ported from the web version's Unit 4)

@MainActor
final class HackmapViewModel: ObservableObject {
    @Published var events: [AttackEvent] = []
    @Published var feedStatuses: [FeedStatus] = []
    @Published var observedTotal: Int = 0
    @Published var fetchedAt: String = ""
    @Published var isLoading = false
    @Published var hasLoaded = false

    var allFailed: Bool {
        hasLoaded && !feedStatuses.isEmpty && feedStatuses.allSatisfy { !$0.ok }
    }

    var countryRanking: [(String, Int)] {
        var counts: [String: Int] = [:]
        for ev in events { counts[ev.country, default: 0] += 1 }
        return counts.sorted { $0.value > $1.value }.prefix(10).map { ($0.key, $0.value) }
    }

    var typeBreakdown: [(String, Int)] {
        var counts: [String: Int] = [:]
        for ev in events { counts[ev.type, default: 0] += 1 }
        return counts.sorted { $0.value > $1.value }.prefix(10).map { ($0.key, $0.value) }
    }

    func load() async {
        if isLoading { return }
        isLoading = true
        defer { isLoading = false }

        // Fetch all feeds in parallel; each feed fails independently.
        struct Outcome {
            let def: FeedDef
            let ok: Bool
            let events: [AttackEvent]
            let total: Int
        }
        let outcomes: [Outcome] = await withTaskGroup(of: Outcome.self) { group in
            for def in feedDefs {
                group.addTask {
                    do {
                        let text = try await fetchText(def.url)
                        if def.isFeodoCSV {
                            let evs = parseFeodoCSV(text)
                            return Outcome(def: def, ok: true, events: evs, total: evs.count)
                        }
                        let parsed = parseIPList(text, source: def.name, typeName: def.typeName)
                        return Outcome(def: def, ok: true, events: parsed.events, total: parsed.total)
                    } catch {
                        return Outcome(def: def, ok: false, events: [], total: 0)
                    }
                }
            }
            var collected: [Outcome] = []
            for await outcome in group { collected.append(outcome) }
            return collected
        }

        // Assemble in the defined feed order so de-duplication keeps
        // the earliest (most detailed) feed's entry, as on the web.
        var merged: [AttackEvent] = []
        var seen = Set<String>()
        var statuses: [FeedStatus] = []
        var totalSum = 0
        for def in feedDefs {
            guard let outcome = outcomes.first(where: { $0.def.id == def.id }) else { continue }
            statuses.append(FeedStatus(name: def.name, ok: outcome.ok, count: outcome.total))
            totalSum += outcome.total
            for ev in outcome.events where !seen.contains(ev.ip) {
                seen.insert(ev.ip)
                merged.append(ev)
            }
        }
        merged = Array(merged.prefix(displayLimit))

        // Geo resolution: single-IP https API, chunked parallelism.
        if !merged.isEmpty {
            let targets = Array(merged.prefix(geoLimit))
            var geoByIP: [String: GeoInfo] = [:]
            var index = 0
            while index < targets.count {
                let chunk = Array(targets[index..<min(index + geoConcurrency, targets.count)])
                let chunkResults: [(String, GeoInfo?)] = await withTaskGroup(of: (String, GeoInfo?).self) { group in
                    for ev in chunk {
                        group.addTask { (ev.ip, await fetchGeo(ip: ev.ip)) }
                    }
                    var pairs: [(String, GeoInfo?)] = []
                    for await pair in group { pairs.append(pair) }
                    return pairs
                }
                for (ip, geo) in chunkResults {
                    if let geo { geoByIP[ip] = geo }
                }
                index += geoConcurrency
            }
            for i in merged.indices {
                if let geo = geoByIP[merged[i].ip] {
                    merged[i].country = geo.country
                    merged[i].countryCode = geo.countryCode
                    merged[i].latitude = geo.latitude
                    merged[i].longitude = geo.longitude
                }
            }
        }

        events = merged
        feedStatuses = statuses
        observedTotal = totalSum
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd HH:mm"
        fetchedAt = formatter.string(from: Date())
        hasLoaded = true
    }
}

// MARK: - Views

struct ContentView: View {
    @StateObject private var model = HackmapViewModel()
    @State private var cameraPosition: MapCameraPosition = .region(
        MKCoordinateRegion(
            center: CLLocationCoordinate2D(latitude: 25, longitude: 10),
            span: MKCoordinateSpan(latitudeDelta: 65, longitudeDelta: 110)
        )
    )

    // Site palette: dark navy #0b1020 / card #131a30 / accent red.
    private let background = Color(red: 0.043, green: 0.063, blue: 0.125)
    private let card = Color(red: 0.075, green: 0.102, blue: 0.188)
    private let accent = Color(red: 1.0, green: 0.365, blue: 0.365)
    private let secondary = Color(white: 0.62)

    var body: some View {
        ZStack {
            background.ignoresSafeArea()
            VStack(spacing: 0) {
                header
                content
            }
        }
        .task {
            if !model.hasLoaded { await model.load() }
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
            if model.isLoading {
                ProgressView().tint(.white)
            }
            Button {
                Task { await model.load() }
            } label: {
                Image(systemName: "arrow.clockwise")
                    .foregroundStyle(.white)
            }
            .disabled(model.isLoading)
            .accessibilityLabel("再読み込み")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(background)
    }

    @ViewBuilder
    private var content: some View {
        if !model.hasLoaded {
            loadingView
        } else if model.allFailed {
            errorView
        } else {
            mainList
        }
    }

    private var loadingView: some View {
        VStack(spacing: 14) {
            ProgressView()
                .tint(.white)
                .scaleEffect(1.4)
            Text("公開フィードを取得中…")
                .font(.footnote)
                .foregroundStyle(secondary)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(background)
    }

    private var errorView: some View {
        VStack(spacing: 14) {
            Image(systemName: "wifi.exclamationmark")
                .font(.system(size: 40))
                .foregroundStyle(accent)
            Text("データを取得できませんでした")
                .font(.headline)
                .foregroundStyle(.white)
            Text("すべてのフィードへの接続に失敗しました。通信環境を確認して、もう一度お試しください。")
                .font(.footnote)
                .foregroundStyle(secondary)
                .multilineTextAlignment(.center)
            Button {
                Task { await model.load() }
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

    private var mainList: some View {
        ScrollView {
            VStack(spacing: 16) {
                mapCard
                statsRow
                rankingCard(title: "国別ランキング（表示分）", pairs: model.countryRanking)
                rankingCard(title: "種別内訳（表示分）", pairs: model.typeBreakdown)
                feedsCard
                eventsCard
                Text("位置情報は概算です。表示は公開フィードの集計で、正確性はデータ源に依存します。")
                    .font(.caption2)
                    .foregroundStyle(secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(16)
        }
    }

    private struct MapPin: Identifiable {
        let id: String
        let ip: String
        let coordinate: CLLocationCoordinate2D
    }

    private var mapCard: some View {
        let pins: [MapPin] = model.events.compactMap { ev in
            guard let coordinate = ev.coordinate else { return nil }
            return MapPin(id: ev.ip, ip: ev.ip, coordinate: coordinate)
        }
        return Map(position: $cameraPosition) {
            ForEach(pins) { pin in
                Marker(pin.ip, systemImage: "circle.fill", coordinate: pin.coordinate)
                    .tint(.orange)
            }
        }
        .frame(height: 320)
        .clipShape(RoundedRectangle(cornerRadius: 12))
        .overlay(alignment: .bottomLeading) {
            Text("地図に表示中 \(pins.count) 件")
                .font(.caption)
                .foregroundStyle(.white)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(.black.opacity(0.55), in: Capsule())
                .padding(8)
        }
    }

    private var statsRow: some View {
        HStack(spacing: 12) {
            statCard(title: "観測総数（全フィード）", value: "\(model.observedTotal)")
            statCard(title: "表示中", value: "\(model.events.count)")
            statCard(title: "最終取得", value: model.fetchedAt.isEmpty ? "-" : model.fetchedAt)
        }
    }

    private func statCard(title: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.caption2)
                .foregroundStyle(secondary)
            Text(value)
                .font(.headline)
                .foregroundStyle(.white)
                .lineLimit(1)
                .minimumScaleFactor(0.6)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(card, in: RoundedRectangle(cornerRadius: 12))
    }

    private func rankingCard(title: String, pairs: [(String, Int)]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.subheadline.bold())
                .foregroundStyle(.white)
            if pairs.isEmpty {
                Text("データなし")
                    .font(.footnote)
                    .foregroundStyle(secondary)
            } else {
                let maxValue = pairs.first?.1 ?? 1
                ForEach(pairs, id: \.0) { pair in
                    VStack(spacing: 3) {
                        HStack {
                            Text(pair.0)
                                .font(.caption)
                                .foregroundStyle(.white)
                                .lineLimit(1)
                            Spacer()
                            Text("\(pair.1)")
                                .font(.caption)
                                .foregroundStyle(secondary)
                        }
                        GeometryReader { proxy in
                            RoundedRectangle(cornerRadius: 3)
                                .fill(accent)
                                .frame(width: proxy.size.width * CGFloat(pair.1) / CGFloat(max(maxValue, 1)), height: 6)
                        }
                        .frame(height: 6)
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .background(card, in: RoundedRectangle(cornerRadius: 12))
    }

    private var feedsCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("フィード状態")
                .font(.subheadline.bold())
                .foregroundStyle(.white)
            ForEach(model.feedStatuses) { feed in
                HStack(spacing: 8) {
                    Image(systemName: feed.ok ? "checkmark.circle.fill" : "xmark.circle.fill")
                        .foregroundStyle(feed.ok ? Color.green : accent)
                    Text(feed.name)
                        .font(.caption)
                        .foregroundStyle(.white)
                        .lineLimit(2)
                    Spacer()
                    Text(feed.ok ? "\(feed.count)件" : "取得失敗")
                        .font(.caption)
                        .foregroundStyle(secondary)
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .background(card, in: RoundedRectangle(cornerRadius: 12))
    }

    private var eventsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("直近イベント")
                .font(.subheadline.bold())
                .foregroundStyle(.white)
            ForEach(model.events) { ev in
                VStack(alignment: .leading, spacing: 2) {
                    HStack {
                        Text(ev.ip)
                            .font(.system(.caption, design: .monospaced).bold())
                            .foregroundStyle(.white)
                        Spacer()
                        Text(ev.country)
                            .font(.caption)
                            .foregroundStyle(secondary)
                    }
                    Text("\(ev.type) ・ \(ev.source)")
                        .font(.caption2)
                        .foregroundStyle(secondary)
                    if !ev.detail.isEmpty {
                        Text(ev.detail)
                            .font(.caption2)
                            .foregroundStyle(secondary)
                    }
                    if !ev.firstSeen.isEmpty {
                        Text(ev.firstSeen)
                            .font(.caption2)
                            .foregroundStyle(secondary)
                    }
                }
                Divider().background(Color.white.opacity(0.12))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .background(card, in: RoundedRectangle(cornerRadius: 12))
    }
}

#Preview {
    ContentView()
}
