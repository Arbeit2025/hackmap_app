//
//  ContentView.swift
//  HackmapApp
//
//  Copyright © 2026 Arbeit. All rights reserved.
//
//  Native implementation: the app fetches the public threat feeds
//  directly (no server of its own), resolves each IP's country with a
//  downloaded country-range database, and shows per-country bubbles
//  on a MapKit map with statistics and an event list.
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
    var hasEventTimestamps: Bool { isFeodoCSV || id == "blocklist_de" }
}

private let feedDefs: [FeedDef] = [
    FeedDef(id: "feodo",
            name: "abuse.ch Feodo Tracker",
            url: "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
            isFeodoCSV: true,
            typeName: "ボットネットC2"),
    FeedDef(id: "blocklist_de",
            name: "blocklist.de",
            url: "https://lists.blocklist.de/lists/dnsbl/all.list",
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

private let eventWindow: TimeInterval = 48 * 60 * 60
private let eventListLimit = 300     // the list view shows at most this many rows
private let countryDetailListLimit = 100  // per-country IP list cap inside the detail sheet
private let autoRefreshInterval: UInt64 = 60_000_000_000  // auto-refresh while foregrounded (60 s, nanoseconds)
private let userAgent = "hackmap-app/1.0 (iOS; Arbeit)"

// Country database: ip-location-db "user-country" IPv4 CSV (PDDL),
// distributed via GitHub Releases. Downloaded on first launch and cached.
private let countryDBURL = "https://github.com/sapics/ip-location-db/releases/download/latest/user-country-ipv4.csv"
private let countryDBCacheName = "user-country-ipv4.csv"

// MARK: - Country centroids (cca2 -> lat, lon)
// Extracted from the public world-countries dataset
// (mledoze/countries, dist/countries.csv: cca2 and latlng columns only).
private let countryCentroids: [String: (Double, Double)] = [
    "AD": (42.5, 1.5),
    "AE": (24.0, 54.0),
    "AF": (33.0, 65.0),
    "AG": (17.05, -61.8),
    "AI": (18.25, -63.17),
    "AL": (41.0, 20.0),
    "AM": (40.0, 45.0),
    "AO": (-12.5, 18.5),
    "AQ": (-90.0, 0.0),
    "AR": (-34.0, -64.0),
    "AS": (-14.33, -170.0),
    "AT": (47.33, 13.33),
    "AU": (-27.0, 133.0),
    "AW": (12.5, -69.97),
    "AX": (60.12, 19.9),
    "AZ": (40.5, 47.5),
    "BA": (44.0, 18.0),
    "BB": (13.17, -59.53),
    "BD": (24.0, 90.0),
    "BE": (50.83, 4.0),
    "BF": (13.0, -2.0),
    "BG": (43.0, 25.0),
    "BH": (26.0, 50.55),
    "BI": (-3.5, 30.0),
    "BJ": (9.5, 2.25),
    "BL": (18.5, -63.42),
    "BM": (32.33, -64.75),
    "BN": (4.5, 114.67),
    "BO": (-17.0, -65.0),
    "BQ": (12.18, -68.25),
    "BR": (-10.0, -55.0),
    "BS": (24.25, -76.0),
    "BT": (27.5, 90.5),
    "BV": (-54.43, 3.4),
    "BW": (-22.0, 24.0),
    "BY": (53.0, 28.0),
    "BZ": (17.25, -88.75),
    "CA": (60.0, -95.0),
    "CC": (-12.5, 96.83),
    "CD": (0.0, 25.0),
    "CF": (7.0, 21.0),
    "CG": (-1.0, 15.0),
    "CH": (47.0, 8.0),
    "CI": (8.0, -5.0),
    "CK": (-21.23, -159.77),
    "CL": (-30.0, -71.0),
    "CM": (6.0, 12.0),
    "CN": (35.0, 105.0),
    "CO": (4.0, -72.0),
    "CR": (10.0, -84.0),
    "CU": (21.5, -80.0),
    "CV": (16.0, -24.0),
    "CW": (12.12, -68.93),
    "CX": (-10.5, 105.67),
    "CY": (35.0, 33.0),
    "CZ": (49.75, 15.5),
    "DE": (51.0, 9.0),
    "DJ": (11.5, 43.0),
    "DK": (56.0, 10.0),
    "DM": (15.42, -61.33),
    "DO": (19.0, -70.67),
    "DZ": (28.0, 3.0),
    "EC": (-2.0, -77.5),
    "EE": (59.0, 26.0),
    "EG": (27.0, 30.0),
    "EH": (24.5, -13.0),
    "ER": (15.0, 39.0),
    "ES": (40.0, -4.0),
    "ET": (8.0, 38.0),
    "FI": (64.0, 26.0),
    "FJ": (-18.0, 175.0),
    "FK": (-51.75, -59.0),
    "FM": (6.92, 158.25),
    "FO": (62.0, -7.0),
    "FR": (46.0, 2.0),
    "GA": (-1.0, 11.75),
    "GB": (54.0, -2.0),
    "GD": (12.12, -61.67),
    "GE": (42.0, 43.5),
    "GF": (4.0, -53.0),
    "GG": (49.47, -2.58),
    "GH": (8.0, -2.0),
    "GI": (36.13, -5.35),
    "GL": (72.0, -40.0),
    "GM": (13.47, -16.57),
    "GN": (11.0, -10.0),
    "GP": (16.25, -61.58),
    "GQ": (2.0, 10.0),
    "GR": (39.0, 22.0),
    "GS": (-54.5, -37.0),
    "GT": (15.5, -90.25),
    "GU": (13.47, 144.78),
    "GW": (12.0, -15.0),
    "GY": (5.0, -59.0),
    "HK": (22.27, 114.19),
    "HM": (-53.1, 72.52),
    "HN": (15.0, -86.5),
    "HR": (45.17, 15.5),
    "HT": (19.0, -72.42),
    "HU": (47.0, 20.0),
    "ID": (-5.0, 120.0),
    "IE": (53.0, -8.0),
    "IL": (31.47, 35.13),
    "IM": (54.25, -4.5),
    "IN": (20.0, 77.0),
    "IO": (-6.0, 71.5),
    "IQ": (33.0, 44.0),
    "IR": (32.0, 53.0),
    "IS": (65.0, -18.0),
    "IT": (42.83, 12.83),
    "JE": (49.25, -2.17),
    "JM": (18.25, -77.5),
    "JO": (31.0, 36.0),
    "JP": (36.0, 138.0),
    "KE": (1.0, 38.0),
    "KG": (41.0, 75.0),
    "KH": (13.0, 105.0),
    "KI": (1.42, 173.0),
    "KM": (-12.17, 44.25),
    "KN": (17.33, -62.75),
    "KP": (40.0, 127.0),
    "KR": (37.0, 127.5),
    "KW": (29.5, 45.75),
    "KY": (19.5, -80.5),
    "KZ": (48.0, 68.0),
    "LA": (18.0, 105.0),
    "LB": (33.83, 35.83),
    "LC": (13.88, -60.97),
    "LI": (47.27, 9.53),
    "LK": (7.0, 81.0),
    "LR": (6.5, -9.5),
    "LS": (-29.5, 28.5),
    "LT": (56.0, 24.0),
    "LU": (49.75, 6.17),
    "LV": (57.0, 25.0),
    "LY": (25.0, 17.0),
    "MA": (32.0, -5.0),
    "MC": (43.73, 7.4),
    "MD": (47.0, 29.0),
    "ME": (42.5, 19.3),
    "MF": (18.08, -63.95),
    "MG": (-20.0, 47.0),
    "MH": (9.0, 168.0),
    "MK": (41.83, 22.0),
    "ML": (17.0, -4.0),
    "MM": (22.0, 98.0),
    "MN": (46.0, 105.0),
    "MO": (22.17, 113.55),
    "MP": (15.2, 145.75),
    "MQ": (14.67, -61.0),
    "MR": (20.0, -12.0),
    "MS": (16.75, -62.2),
    "MT": (35.83, 14.58),
    "MU": (-20.28, 57.55),
    "MV": (3.25, 73.0),
    "MW": (-13.5, 34.0),
    "MX": (23.0, -102.0),
    "MY": (2.5, 112.5),
    "MZ": (-18.25, 35.0),
    "NA": (-22.0, 17.0),
    "NC": (-21.5, 165.5),
    "NE": (16.0, 8.0),
    "NF": (-29.03, 167.95),
    "NG": (10.0, 8.0),
    "NI": (13.0, -85.0),
    "NL": (52.5, 5.75),
    "NO": (62.0, 10.0),
    "NP": (28.0, 84.0),
    "NR": (-0.53, 166.92),
    "NU": (-19.03, -169.87),
    "NZ": (-41.0, 174.0),
    "OM": (21.0, 57.0),
    "PA": (9.0, -80.0),
    "PE": (-10.0, -76.0),
    "PF": (-15.0, -140.0),
    "PG": (-6.0, 147.0),
    "PH": (13.0, 122.0),
    "PK": (30.0, 70.0),
    "PL": (52.0, 20.0),
    "PM": (46.83, -56.33),
    "PN": (-25.07, -130.1),
    "PR": (18.25, -66.5),
    "PS": (31.9, 35.2),
    "PT": (39.5, -8.0),
    "PW": (7.5, 134.5),
    "PY": (-23.0, -58.0),
    "QA": (25.5, 51.25),
    "RE": (-21.15, 55.5),
    "RO": (46.0, 25.0),
    "RS": (44.0, 21.0),
    "RU": (60.0, 100.0),
    "RW": (-2.0, 30.0),
    "SA": (25.0, 45.0),
    "SB": (-8.0, 159.0),
    "SC": (-4.58, 55.67),
    "SD": (15.0, 30.0),
    "SE": (62.0, 15.0),
    "SG": (1.37, 103.8),
    "SH": (-15.95, -5.72),
    "SI": (46.12, 14.82),
    "SJ": (78.0, 20.0),
    "SK": (48.67, 19.5),
    "SL": (8.5, -11.5),
    "SM": (43.77, 12.42),
    "SN": (14.0, -14.0),
    "SO": (10.0, 49.0),
    "SR": (4.0, -56.0),
    "SS": (7.0, 30.0),
    "ST": (1.0, 7.0),
    "SV": (13.83, -88.92),
    "SX": (18.03, -63.05),
    "SY": (35.0, 38.0),
    "SZ": (-26.5, 31.5),
    "TC": (21.75, -71.58),
    "TD": (15.0, 19.0),
    "TF": (-49.25, 69.17),
    "TG": (8.0, 1.17),
    "TH": (15.0, 100.0),
    "TJ": (39.0, 71.0),
    "TK": (-9.0, -172.0),
    "TL": (-8.83, 125.92),
    "TM": (40.0, 60.0),
    "TN": (34.0, 9.0),
    "TO": (-20.0, -175.0),
    "TR": (39.0, 35.0),
    "TT": (11.0, -61.0),
    "TV": (-8.0, 178.0),
    "TW": (23.5, 121.0),
    "TZ": (-6.0, 35.0),
    "UA": (49.0, 32.0),
    "UG": (1.0, 32.0),
    "UM": (19.3, 166.63),
    "US": (38.0, -97.0),
    "UY": (-33.0, -56.0),
    "UZ": (41.0, 64.0),
    "VA": (41.9, 12.45),
    "VC": (13.25, -61.2),
    "VE": (8.0, -66.0),
    "VG": (18.43, -64.62),
    "VI": (18.35, -64.93),
    "VN": (16.17, 107.83),
    "VU": (-16.0, 167.0),
    "WF": (-13.3, -176.2),
    "WS": (-13.58, -172.33),
    "XK": (42.67, 21.17),
    "YE": (15.0, 48.0),
    "YT": (-12.83, 45.17),
    "ZA": (-29.0, 24.0),
    "ZM": (-15.0, 30.0),
    "ZW": (-20.0, 30.0),
]

// MARK: - Models

struct AttackEvent: Identifiable {
    var id: String { ip }
    let ip: String
    let source: String
    let type: String
    let detail: String
    let observedAt: Date
    var isAppObserved: Bool = false
    var firstSeen: String {
        let timestamp = observedAt.ISO8601Format().replacingOccurrences(of: "T", with: " ")
            .replacingOccurrences(of: "Z", with: " UTC")
        return isAppObserved ? "アプリ観測: \(timestamp)" : timestamp
    }
    var country: String = "不明"
    var countryCode: String = ""
}

struct FeedStatus: Identifiable {
    var id: String { name }
    let name: String
    let ok: Bool
    let count: Int
}

/// Snapshot of one country's events, taken at bubble-tap time.
/// The sheet renders from this value-type copy, so a background
/// auto-refresh replacing the model's events never mutates a sheet that
/// is already open; timestamps outside the 48-hour window expire.
struct CountryDetailSnapshot: Identifiable {
    var id: String { code }
    let code: String
    let name: String
    let allEvents: [AttackEvent]

    var total: Int { allEvents.count }
    var typeCounts: [(String, Int)] { counts(by: \.type) }
    var sourceCounts: [(String, Int)] { counts(by: \.source) }
    var events: [AttackEvent] { Array(allEvents.prefix(countryDetailListLimit)) }

    private func counts(by keyPath: KeyPath<AttackEvent, String>) -> [(String, Int)] {
        var totals: [String: Int] = [:]
        for event in allEvents { totals[event[keyPath: keyPath], default: 0] += 1 }
        return totals.sorted { $0.value > $1.value }.map { ($0.key, $0.value) }
    }

    func recent(at now: Date) -> CountryDetailSnapshot {
        CountryDetailSnapshot(code: code, name: name,
                              allEvents: recentEvents(allEvents, at: now))
    }
}

func japaneseCountryName(_ code: String) -> String {
    if code.isEmpty { return "不明" }
    return Locale(identifier: "ja_JP").localizedString(forRegionCode: code) ?? code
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

private func ipv4ToUInt32(_ value: String) -> UInt32? {
    guard let b = parseIPv4(value) else { return nil }
    return (UInt32(b[0]) << 24) | (UInt32(b[1]) << 16) | (UInt32(b[2]) << 8) | UInt32(b[3])
}

private func isGlobalIPv4(_ b: [Int]) -> Bool {
    let a = b[0], second = b[1], third = b[2]
    if a == 0 || a == 10 || a == 127 || a >= 224 { return false }
    if a == 100 && (64...127).contains(second) { return false }        // CGNAT shared space
    if a == 169 && second == 254 { return false }                      // link local
    if a == 172 && (16...31).contains(second) { return false }         // private
    if a == 192 && second == 168 { return false }                      // private
    if a == 192 && second == 0 && (third == 0 || third == 2) { return false }
    if a == 198 && (second == 18 || second == 19) { return false }     // benchmarking
    if a == 198 && second == 51 && third == 100 { return false }       // TEST-NET-2
    if a == 203 && second == 0 && third == 113 { return false }        // TEST-NET-3
    return true
}

private func validGlobalIP(_ raw: String) -> String? {
    let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    if let bytes = parseIPv4(value) {
        return isGlobalIPv4(bytes) ? value : nil
    }
    // Minimal IPv6 handling: hex groups and ':' only, excluding well-known non-global prefixes.
    // (The country database below is IPv4-only, so IPv6 events stay country-unknown.)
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

// MARK: - Parsers (ported from the web version's Unit 2; full data, no sampling)

/// Timestamp comparisons use a rolling 48-hour UTC window, not calendar days.
private func isRecent(_ date: Date, at now: Date) -> Bool {
    date <= now && date >= now.addingTimeInterval(-eventWindow)
}

private func recentEvents(_ events: [AttackEvent], at now: Date) -> [AttackEvent] {
    events.filter { isRecent($0.observedAt, at: now) }
}

/// One record per IP. Prefer a real source timestamp to a local-observation
/// timestamp; otherwise the newest wins, with feed order breaking ties.
private func newestFirst(_ events: [AttackEvent]) -> [AttackEvent] {
    var byIP: [String: AttackEvent] = [:]
    for event in events {
        if let previous = byIP[event.ip] {
            if !previous.isAppObserved && event.isAppObserved { continue }
            if previous.isAppObserved == event.isAppObserved && previous.observedAt >= event.observedAt { continue }
        }
        byIP[event.ip] = event
    }
    return byIP.values.sorted {
        if $0.observedAt != $1.observedAt { return $0.observedAt > $1.observedAt }
        return $0.ip < $1.ip
    }
}

private func parseFeodoCSV(_ text: String) -> [AttackEvent] {
    let bodyLines = text.components(separatedBy: .newlines)
        .filter { !$0.hasPrefix("#") && !$0.trimmingCharacters(in: .whitespaces).isEmpty }
    guard let headerLine = bodyLines.first else { return [] }
    // Feodo quotes its header and values (IP/port/time/malware contain no commas).
    let trimCharacters = CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "\""))
    func columns(_ line: String) -> [String] {
        line.split(separator: ",", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: trimCharacters) }
    }
    let header = columns(headerLine)
    func column(_ name: String) -> Int? { header.firstIndex(of: name) }
    guard let ipIdx = column("dst_ip"), let firstSeenIdx = column("first_seen_utc") else { return [] }
    let malwareIdx = column("malware")
    let portIdx = column("dst_port")
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.timeZone = TimeZone(secondsFromGMT: 0)
    formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
    formatter.isLenient = false

    var events: [AttackEvent] = []
    for line in bodyLines.dropFirst() {
        let cols = columns(line)
        guard cols.count > max(ipIdx, firstSeenIdx),
              let ip = validGlobalIP(cols[ipIdx]),
              let observedAt = formatter.date(from: cols[firstSeenIdx]),
              formatter.string(from: observedAt) == cols[firstSeenIdx] else { continue }
        var detail = ""
        if let i = malwareIdx, cols.count > i { detail = cols[i] }
        if let i = portIdx, cols.count > i, !cols[i].isEmpty {
            detail = detail.isEmpty ? "port \(cols[i])" : "\(detail) (port \(cols[i]))"
        }
        events.append(AttackEvent(ip: ip, source: "abuse.ch Feodo Tracker",
                                  type: "ボットネットC2", detail: detail, observedAt: observedAt))
    }
    return events
}

/// blocklist.de publishes per-IP Last-Attack Unix timestamps in its official
/// rbldnsd all.list zone. The plain all.txt list does not carry event times.
/// See https://www.blocklist.de/en/rbldns.html and /en/export.html.
private func parseBlocklistZone(_ text: String, source: String, typeName: String) -> [AttackEvent] {
    var events: [AttackEvent] = []
    for line in text.split(whereSeparator: { $0.isNewline }) {
        // Ignore DNS metadata/defaults and entries without an exact time.
        guard let colon = line.firstIndex(of: ":"),
              let rawIP = validGlobalIP(String(line[..<colon])),
              let marker = line.range(of: "Last-Attack: "),
              marker.lowerBound > colon else { continue }
        let tail = line[marker.upperBound...]
        let seconds = tail.prefix(while: { $0.isASCII && $0.isNumber })
        guard !seconds.isEmpty, let unix = Int64(seconds), unix > 0,
              seconds.count <= 10, tail.dropFirst(seconds.count).first == ")" else { continue }
        let observedAt = Date(timeIntervalSince1970: TimeInterval(unix))
        events.append(AttackEvent(ip: rawIP, source: source, type: typeName,
                                  detail: "", observedAt: observedAt))
    }
    return events
}

/// Stateless validation of the complete untimestamped feed (no sampling).
private func parseIPList(_ text: String) -> Set<String> {
    Set(text.split(whereSeparator: { $0.isNewline }).compactMap { validGlobalIP(String($0)) })
}

/// The undated feeds provide no actual attack time. Track only changes
/// between successful snapshots, never reset unchanged IPs to "now".
/// Persist the baseline across launches to prevent old IPs becoming new
/// again after an app restart; only the most recent observation is retained.
private struct UndatedFeedSnapshot: Codable {
    let checkedAt: Date
    let presentIPs: Set<String>
    let newlyObserved: [String: Date]

    func updating(with ips: Set<String>, at now: Date) -> UndatedFeedSnapshot {
        var recent = newlyObserved.filter { ips.contains($0.key) && isRecent($0.value, at: now) }
        if isRecent(checkedAt, at: now) {
            for ip in ips.subtracting(presentIPs) { recent[ip] = now }
        }
        return UndatedFeedSnapshot(checkedAt: now, presentIPs: ips, newlyObserved: recent)
    }
}

private func snapshotFileURL() -> URL? {
    FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?.appendingPathComponent("hackmap-feed-observations-v1.json")
}

private func loadUndatedSnapshots() -> [String: UndatedFeedSnapshot] {
    guard let url = snapshotFileURL(),
          let data = try? Data(contentsOf: url),
          let snapshots = try? JSONDecoder().decode([String: UndatedFeedSnapshot].self, from: data) else { return [:] }
    return snapshots
}

private func saveUndatedSnapshots(_ snapshots: [String: UndatedFeedSnapshot]) {
    guard let url = snapshotFileURL(), let data = try? JSONEncoder().encode(snapshots) else { return }
    do {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try data.write(to: url, options: .atomic)
    } catch {
        // An unavailable cache must not preclude fresh network data.
    }
}

// MARK: - Country database (download + cache + binary search)

struct CountryDB {
    let starts: [UInt32]
    let ends: [UInt32]
    let codes: [String]

    func countryCode(forIP ip: String) -> String? {
        guard let value = ipv4ToUInt32(ip) else { return nil }
        var lo = 0
        var hi = starts.count - 1
        while lo <= hi {
            let mid = (lo + hi) / 2
            if value < starts[mid] {
                hi = mid - 1
            } else if value > ends[mid] {
                lo = mid + 1
            } else {
                return codes[mid]
            }
        }
        return nil
    }

    static func parse(csv: String) -> CountryDB? {
        var starts: [UInt32] = []
        var ends: [UInt32] = []
        var codes: [String] = []
        starts.reserveCapacity(320_000)
        ends.reserveCapacity(320_000)
        codes.reserveCapacity(320_000)
        for line in csv.split(separator: "\n", omittingEmptySubsequences: true) {
            let parts = line.split(separator: ",", omittingEmptySubsequences: false)
            guard parts.count == 3,
                  let s = ipv4ToUInt32(String(parts[0])),
                  let e = ipv4ToUInt32(String(parts[1])) else { continue }
            starts.append(s)
            ends.append(e)
            codes.append(String(parts[2]).trimmingCharacters(in: .whitespaces))
        }
        guard starts.count > 1000 else { return nil }
        return CountryDB(starts: starts, ends: ends, codes: codes)
    }
}

private func loadCountryDB() async -> (db: CountryDB?, source: String) {
    let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
    let cacheURL = caches?.appendingPathComponent(countryDBCacheName)
    if let cacheURL, let data = try? Data(contentsOf: cacheURL), data.count > 1_000_000 {
        let text = String(decoding: data, as: UTF8.self)
        if let db = await Task.detached(priority: .userInitiated) { CountryDB.parse(csv: text) }.value {
            return (db, "キャッシュ")
        }
    }
    guard let url = URL(string: countryDBURL) else { return (nil, "取得失敗") }
    var request = URLRequest(url: url)
    request.timeoutInterval = 60
    request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
    guard let (data, response) = try? await URLSession.shared.data(for: request),
          (response as? HTTPURLResponse)?.statusCode == 200 else {
        return (nil, "取得失敗")
    }
    if let cacheURL {
        try? data.write(to: cacheURL, options: .atomic)
    }
    let text = String(decoding: data, as: UTF8.self)
    if let db = await Task.detached(priority: .userInitiated) { CountryDB.parse(csv: text) }.value {
        return (db, "ダウンロード")
    }
    return (nil, "取得失敗")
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

// MARK: - View model (collection logic ported from the web version's Unit 4)

@MainActor
final class HackmapViewModel: ObservableObject {
    @Published var events: [AttackEvent] = []
    @Published var feedStatuses: [FeedStatus] = []
    @Published var observedTotal: Int = 0
    @Published var fetchedAt: String = ""
    @Published var isLoading = false
    @Published var hasLoaded = false
    @Published var countryDBSource: String = ""

    // The parsed country database is kept in memory after the first load,
    // so auto-refreshes only re-fetch the feeds and never re-download or
    // re-parse the (roughly 9.5 MB) database file. The on-disk cache in
    // loadCountryDB() still applies across app launches.
    private var cachedCountryDB: CountryDB?
    private var countryDBResolved = false

    // Cold app launches always fetch fresh. Only the undated feeds' prior
    // IP membership and recent local-observation timestamps are persisted
    // to avoid reporting unchanged IPs as newly observed after relaunch.
    // This completion timestamp controls the foreground refresh interval.
    private var lastLoadFinishedAt: Date?
    private var timestampsByFeed: [String: [Date]] = [:]
    private var undatedSnapshots = loadUndatedSnapshots()

    func pruneExpired(at now: Date) {
        events = recentEvents(events, at: now)
        timestampsByFeed = timestampsByFeed.mapValues { $0.filter { isRecent($0, at: now) } }
        observedTotal = timestampsByFeed.values.reduce(0) { $0 + $1.count }
        feedStatuses = feedStatuses.map { status in
            FeedStatus(name: status.name, ok: status.ok,
                       count: status.ok ? (timestampsByFeed[status.name]?.count ?? 0) : 0)
        }
    }

    /// True when the last completed fetch is at least 60 seconds old.
    var isStale: Bool {
        guard let lastLoadFinishedAt else { return true }
        return Date().timeIntervalSince(lastLoadFinishedAt) >= 60
    }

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

    /// Per-country totals for the map bubbles (only countries with a centroid).
    var countryBubbles: [(code: String, count: Int)] {
        var counts: [String: Int] = [:]
        for ev in events where !ev.countryCode.isEmpty {
            counts[ev.countryCode, default: 0] += 1
        }
        return counts
            .filter { countryCentroids[$0.key] != nil }
            .map { (code: $0.key, count: $0.value) }
            .sorted { $0.count > $1.count }
    }

    /// Builds a snapshot for the country detail sheet. Aggregates over
    /// ALL events in memory (not the 300-row recent-events list), and
    /// caps only the IP rows handed to the sheet at
    /// countryDetailListLimit so huge countries stay light to render.
    func countryDetail(code: String) -> CountryDetailSnapshot? {
        let matched = events.filter { $0.countryCode == code }
        guard let first = matched.first else { return nil }
        let snapshot = CountryDetailSnapshot(code: code, name: first.country, allEvents: matched)
            .recent(at: Date())
        return snapshot.total > 0 ? snapshot : nil
    }

    func load() async {
        if isLoading { return }
        pruneExpired(at: Date())
        isLoading = true
        defer {
            isLoading = false
            lastLoadFinishedAt = Date()
        }

        // Country DB is fetched at most once per app run (see cachedCountryDB);
        // on auto-refreshes only the feeds below are re-fetched.
        let dbHandle: Task<(db: CountryDB?, source: String), Never>? =
            countryDBResolved ? nil : Task { await loadCountryDB() }

        struct Outcome {
            let def: FeedDef
            let ok: Bool
            let events: [AttackEvent]
            let undatedIPs: Set<String>?
        }
        let outcomes: [Outcome] = await withTaskGroup(of: Outcome.self) { group in
            for def in feedDefs {
                group.addTask {
                    do {
                        let text = try await fetchText(def.url)
                        if def.isFeodoCSV {
                            return Outcome(def: def, ok: true, events: parseFeodoCSV(text), undatedIPs: nil)
                        } else if def.id == "blocklist_de" {
                            return Outcome(def: def, ok: true,
                                           events: parseBlocklistZone(text, source: def.name, typeName: def.typeName),
                                           undatedIPs: nil)
                        } else {
                            let ips = parseIPList(text)
                            // Ignore a malformed/empty response rather than treating
                            // its next successful download as all-new IPs.
                            guard !ips.isEmpty else { throw URLError(.cannotParseResponse) }
                            return Outcome(def: def, ok: true, events: [], undatedIPs: ips)
                        }
                    } catch {
                        return Outcome(def: def, ok: false, events: [], undatedIPs: nil)
                    }
                }
            }
            var collected: [Outcome] = []
            for await outcome in group { collected.append(outcome) }
            return collected
        }

        // Filter before de-duplication so an old duplicate cannot hide a new one.
        let now = Date()
        var candidates: [AttackEvent] = []
        var timestamps: [String: [Date]] = [:]
        var statuses: [FeedStatus] = []
        var didUpdateSnapshots = false
        for def in feedDefs {
            guard let outcome = outcomes.first(where: { $0.def.id == def.id }) else { continue }
            var observed = outcome.events
            if let ips = outcome.undatedIPs {
                let snapshot = undatedSnapshots[def.id]?.updating(with: ips, at: now)
                    ?? UndatedFeedSnapshot(checkedAt: now, presentIPs: ips, newlyObserved: [:])
                undatedSnapshots[def.id] = snapshot
                didUpdateSnapshots = true
                observed = snapshot.newlyObserved.map { (ip, date) in
                    AttackEvent(ip: ip, source: def.name, type: def.typeName,
                                detail: "", observedAt: date, isAppObserved: true)
                }
            }
            let recent = newestFirst(recentEvents(observed, at: now))
            timestamps[def.name] = recent.map(\.observedAt)
            statuses.append(FeedStatus(name: def.name, ok: outcome.ok, count: recent.count))
            candidates.append(contentsOf: recent)
        }
        if didUpdateSnapshots { saveUndatedSnapshots(undatedSnapshots) }
        var merged = newestFirst(candidates)

        // Country resolution from the local range database (no per-IP API calls).
        let db: CountryDB?
        if let dbHandle {
            let result = await dbHandle.value
            cachedCountryDB = result.db
            countryDBSource = result.source
            // Only a successful load is final for this app run; a failed
            // download is retried on the next refresh.
            countryDBResolved = result.db != nil
            db = result.db
        } else {
            db = cachedCountryDB
        }
        if let db {
            for i in merged.indices {
                if let code = db.countryCode(forIP: merged[i].ip) {
                    merged[i].countryCode = code
                    merged[i].country = japaneseCountryName(code)
                }
            }
        }

        // If a refresh fails on every feed while previous data is on screen,
        // keep showing that data and only update the feed status card.
        let anyFeedOK = statuses.contains { $0.ok }
        if hasLoaded && !events.isEmpty && !anyFeedOK {
            feedStatuses = statuses
            pruneExpired(at: Date())
            return
        }

        events = merged
        feedStatuses = statuses
        timestampsByFeed = timestamps
        pruneExpired(at: Date())
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd HH:mm"
        fetchedAt = formatter.string(from: Date())
        hasLoaded = true
    }
}

// MARK: - Views

struct ContentView: View {
    @StateObject private var model = HackmapViewModel()
    @Environment(\.scenePhase) private var scenePhase
    @State private var cameraPosition: MapCameraPosition = .region(
        MKCoordinateRegion(
            center: CLLocationCoordinate2D(latitude: 25, longitude: 10),
            span: MKCoordinateSpan(latitudeDelta: 65, longitudeDelta: 110)
        )
    )
    @State private var countryDetail: CountryDetailSnapshot?
    @State private var eventsExpanded = false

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
        // Initial load, then auto-refresh every 60 seconds while the app is
        // in the foreground. The task is keyed to scenePhase: it is cancelled
        // when the view disappears and does not run while the app is in the
        // background; it restarts when the app becomes active again.
        // Event data is fetched fresh on a cold launch; the baseline for
        // undated feeds alone is persisted. When returning from the background,
        // data whose last fetch is 60+ seconds old is refreshed immediately
        // instead of waiting for the next timer tick.
        // During a refresh the previous data stays on screen (see load()).
        .task(id: scenePhase) {
            guard scenePhase == .active else { return }
            model.pruneExpired(at: Date())
            if !model.hasLoaded || model.isStale { await model.load() }
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: autoRefreshInterval)
                if Task.isCancelled { break }
                await model.load()
            }
        }
        // Country detail sheet: opened from a map bubble tap, rendered
        // from the tap-time snapshot (see CountryDetailSnapshot).
        .sheet(item: $countryDetail) { detail in
            TimelineView(.periodic(from: .now, by: 60)) { context in
                CountryDetailView(detail: detail.recent(at: context.date))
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
            if model.isLoading {
                ProgressView().tint(.white)
            }
            // Reload icon stays frameless (no circular background/border)
            // per the user's decision; the plain icon itself is the button.
            // .buttonStyle(.plain) is required: with the default style,
            // current iOS renders a filled circular (glass) button
            // background around the icon, which build 2 showed on device.
            Button {
                Task { await model.load() }
            } label: {
                Image(systemName: "arrow.clockwise")
                    .foregroundStyle(.white)
                    .frame(width: 36, height: 36)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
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
                rankingCard(title: "国別ランキング", pairs: model.countryRanking)
                rankingCard(title: "種別内訳", pairs: model.typeBreakdown)
                feedsCard
                eventsCard
            }
            .padding(16)
        }
    }

    private func bubbleDiameter(count: Int) -> CGFloat {
        // Log scale so a few huge countries do not swallow the map.
        let scaled = 18.0 + log10(Double(count) + 1.0) * 13.0
        return CGFloat(min(58.0, scaled))
    }

    private struct BubblePin: Identifiable {
        var id: String { code }
        let code: String
        let count: Int
        let coordinate: CLLocationCoordinate2D
    }

    private var mapCard: some View {
        let pins: [BubblePin] = model.countryBubbles.compactMap { bubble in
            guard let centroid = countryCentroids[bubble.code] else { return nil }
            return BubblePin(code: bubble.code, count: bubble.count,
                             coordinate: CLLocationCoordinate2D(latitude: centroid.0, longitude: centroid.1))
        }
        return Map(position: $cameraPosition) {
            ForEach(pins) { pin in
                Annotation(japaneseCountryName(pin.code), coordinate: pin.coordinate) {
                    ZStack {
                        Circle()
                            .fill(accent.opacity(0.65))
                        Circle()
                            .strokeBorder(.white.opacity(0.7), lineWidth: 1)
                        Text(pin.count >= 1000
                             ? String(format: "%.1fk", Double(pin.count) / 1000.0)
                             : "\(pin.count)")
                            .font(.caption2.bold())
                            .foregroundStyle(.white)
                    }
                    .frame(width: bubbleDiameter(count: pin.count),
                           height: bubbleDiameter(count: pin.count))
                    .onTapGesture {
                        countryDetail = model.countryDetail(code: pin.code)
                    }
                }
            }
        }
        .frame(height: 320)
        .clipShape(RoundedRectangle(cornerRadius: 12))
        .overlay(alignment: .bottomLeading) {
            Text("国別バブル \(pins.count) か国")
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
            statCard(title: "観測総数", value: "\(model.observedTotal)")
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
                    Text(feed.ok
                         ? (feedDefs.contains(where: { $0.name == feed.name && !$0.hasEventTimestamps })
                            ? "\(feed.count)件（アプリ観測）" : "\(feed.count)件")
                         : "取得失敗")
                        .font(.caption)
                        .foregroundStyle(secondary)
                }
            }
            HStack(spacing: 8) {
                Image(systemName: model.countryDBSource == "取得失敗" ? "xmark.circle.fill" : "checkmark.circle.fill")
                    .foregroundStyle(model.countryDBSource == "取得失敗" ? accent : Color.green)
                Text("国別IPデータベース")
                    .font(.caption)
                    .foregroundStyle(.white)
                Spacer()
                Text(model.countryDBSource)
                    .font(.caption)
                    .foregroundStyle(secondary)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .background(card, in: RoundedRectangle(cornerRadius: 12))
    }

    private var eventsCard: some View {
        let shown = Array(model.events.prefix(eventListLimit))
        return VStack(alignment: .leading, spacing: 10) {
            // Collapsed by default (user request): only the heading shows
            // until tapped; the count note sits at the top of the expanded
            // area instead of cluttering the heading.
            DisclosureGroup(isExpanded: $eventsExpanded) {
                VStack(alignment: .leading, spacing: 10) {
                    Text(model.events.count > eventListLimit
                         ? "先頭\(eventListLimit)件／全\(model.events.count)件"
                         : "全\(model.events.count)件")
                        .font(.caption)
                        .foregroundStyle(secondary)
                        .padding(.top, 6)
                    ForEach(shown) { ev in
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
            } label: {
                Text("直近イベント")
                    .font(.subheadline.bold())
                    .foregroundStyle(.white)
            }
            .tint(secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .background(card, in: RoundedRectangle(cornerRadius: 12))
    }
}

// MARK: - Country detail sheet

/// Detail sheet for one country, opened by tapping its map bubble.
/// Renders entirely from the tap-time CountryDetailSnapshot, so an
/// auto-refresh landing while the sheet is open cannot replace its
/// contents; only events that age out of the 48-hour window are removed.
/// Dismisses by swipe or the close button.
struct CountryDetailView: View {
    let detail: CountryDetailSnapshot
    @Environment(\.dismiss) private var dismiss

    private let background = Color(red: 0.043, green: 0.063, blue: 0.125)
    private let card = Color(red: 0.075, green: 0.102, blue: 0.188)
    private let accent = Color(red: 1.0, green: 0.365, blue: 0.365)
    private let secondary = Color(white: 0.62)

    var body: some View {
        ZStack {
            background.ignoresSafeArea()
            ScrollView {
                VStack(spacing: 16) {
                    headerRow
                    breakdownCard(title: "種別内訳", pairs: detail.typeCounts)
                    breakdownCard(title: "データ源", pairs: detail.sourceCounts)
                    ipListCard
                }
                .padding(16)
            }
        }
        .presentationDragIndicator(.visible)
    }

    private var headerRow: some View {
        HStack(alignment: .top, spacing: 10) {
            VStack(alignment: .leading, spacing: 4) {
                Text(detail.name)
                    .font(.title3.bold())
                    .foregroundStyle(.white)
                Text("\(detail.total)件")
                    .font(.headline)
                    .foregroundStyle(accent)
            }
            Spacer()
            Button {
                dismiss()
            } label: {
                Image(systemName: "xmark")
                    .foregroundStyle(.white)
                    .frame(width: 32, height: 32)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("閉じる")
        }
    }

    private func breakdownCard(title: String, pairs: [(String, Int)]) -> some View {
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

    private var ipListCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("IP一覧")
                .font(.subheadline.bold())
                .foregroundStyle(.white)
            Text(detail.total > countryDetailListLimit
                 ? "先頭\(countryDetailListLimit)件／全\(detail.total)件"
                 : "全\(detail.total)件")
                .font(.caption)
                .foregroundStyle(secondary)
            ForEach(detail.events) { ev in
                VStack(alignment: .leading, spacing: 2) {
                    Text(ev.ip)
                        .font(.system(.caption, design: .monospaced).bold())
                        .foregroundStyle(.white)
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

