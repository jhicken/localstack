import AppKit
import CryptoKit
import Foundation
import Security

/// A published LStack release on GitHub that this Mac can install.
struct UpdateRelease: Equatable, Sendable {
    let version: String
    let page: URL
    let zip: URL
    let checksums: URL

    var zipName: String { zip.lastPathComponent }

    /// The parts of GitHub's `releases/latest` response the updater needs.
    struct GitHub: Decodable {
        struct Asset: Decodable {
            let name: String
            let browser_download_url: URL
        }
        let tag_name: String
        let html_url: URL
        let draft: Bool?
        let prerelease: Bool?
        let assets: [Asset]
    }

    /// Nil for drafts, prereleases and releases without a zip + checksums for `arch`.
    init?(_ r: GitHub, arch: String) {
        guard r.draft != true, r.prerelease != true else { return nil }
        let v = r.tag_name.hasPrefix("v") ? String(r.tag_name.dropFirst()) : r.tag_name
        guard Self.parse(v) != nil,
              let zip = r.assets.first(where: { $0.name == "LStack-\(v)-\(arch).zip" }),
              let sums = r.assets.first(where: { $0.name == "LStack-\(v)-\(arch).sha256" }) else { return nil }
        version = v
        page = r.html_url
        self.zip = zip.browser_download_url
        checksums = sums.browser_download_url
    }

    /// "1.2.3" (or "1.2.3-beta") → [1, 2, 3].
    static func parse(_ v: String) -> [Int]? {
        let core = v.split(separator: "-", maxSplits: 1).first.map(String.init) ?? v
        let parts = core.split(separator: ".").map { Int($0) }
        guard parts.count == 3, parts.allSatisfy({ $0 != nil }) else { return nil }
        return parts.compactMap { $0 }
    }

    static func isNewer(_ a: String, than b: String) -> Bool {
        guard let a = parse(a) else { return false }
        guard let b = parse(b) else { return true }
        return b.lexicographicallyPrecedes(a)
    }

    /// The SHA-256 listed for `file` in `shasum -a 256` output.
    static func checksum(for file: String, in listing: String) -> String? {
        for line in listing.split(whereSeparator: \.isNewline) {
            let f = line.split(whereSeparator: \.isWhitespace)
            guard f.count >= 2 else { continue }
            let name = f[f.count - 1].hasPrefix("*") ? String(f[f.count - 1].dropFirst()) : String(f[f.count - 1])
            if name == file { return f[0].lowercased() }
        }
        return nil
    }
}

/// Checks GitHub for new LStack releases and installs them in place: download, verify the checksum and that
/// the new app is signed by the same certificate as this one, swap the bundle, relaunch. The relaunched app
/// then restarts the daemon, whose binary was replaced (see `AppStore.restartReplacedDaemon`).
@MainActor
@Observable
final class Updater {
    enum Phase: Equatable { case idle, checking, downloading, installing }

    static let repo = "jhicken/localstack"
    static let autoInstallKey = "updates.autoInstall"
    static let manualDaemonKey = "updates.manualDaemon"
    private static let dismissedKey = "updates.dismissed"
    private static let interval: Duration = .seconds(6 * 3600)
    /// The certificate releases are signed with (see macos/signing.sh).
    nonisolated static let signingName = "LStack Release Signing"

    private(set) var phase: Phase = .idle
    private(set) var available: UpdateRelease?
    private(set) var lastChecked: Date?
    private(set) var error: String?
    /// A version the user hid from the menu (Settings still offers it).
    var dismissed: String? = UserDefaults.standard.string(forKey: dismissedKey) {
        didSet { UserDefaults.standard.set(dismissed, forKey: Self.dismissedKey) }
    }
    var autoInstall: Bool = UserDefaults.standard.object(forKey: autoInstallKey) as? Bool ?? true {
        didSet { UserDefaults.standard.set(autoInstall, forKey: Self.autoInstallKey) }
    }
    /// Leave the background service on its old version after an app update until the user updates it
    /// (Settings → Background service, or the menu banner).
    var manualDaemon: Bool = UserDefaults.standard.bool(forKey: manualDaemonKey) {
        didSet { UserDefaults.standard.set(manualDaemon, forKey: Self.manualDaemonKey) }
    }

    let current = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.0.0"
    /// A version whose automatic install failed; not retried automatically until a newer one appears.
    private var failedVersion: String?
    private var loop: Task<Void, Never>?

    /// Why this copy can't update itself, or nil if it can.
    var unsupportedReason: String? {
        let env = ProcessInfo.processInfo.environment
        if env["LSTACK_NO_UPDATES"] != nil || env["LSTACK_SNAPSHOT"] != nil { return "Updates are turned off (LSTACK_NO_UPDATES)." }
        if Bundle.main.bundleIdentifier != "dev.lstack.menubar" || !Helper.isBundled { return "This is a development build." }
        if !Helper.inApplications { return "Move LStack to Applications to get updates." }
        #if !arch(arm64)
        return "Releases are built for Apple silicon only."
        #else
        return nil
        #endif
    }

    /// The menu shows a banner while installing, after a failed install, and for updates that wait for a click.
    var showBanner: Bool {
        if phase == .downloading || phase == .installing { return true }
        guard let available, available.version != dismissed else { return false }
        return error != nil || !autoInstall
    }

    func dismissBanner() {
        dismissed = available?.version
        error = nil
    }

    func start() {
        guard loop == nil, unsupportedReason == nil else { return }
        loop = Task {
            try? await Task.sleep(for: .seconds(15))
            while !Task.isCancelled {
                await check()
                try? await Task.sleep(for: Self.interval)
            }
        }
    }

    func check(userInitiated: Bool = false) async {
        guard phase == .idle, unsupportedReason == nil else { return }
        phase = .checking
        if userInitiated { error = nil }
        do {
            var req = URLRequest(url: URL(string: "https://api.github.com/repos/\(Self.repo)/releases/latest")!)
            req.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
            req.setValue("LStack/\(current)", forHTTPHeaderField: "User-Agent")
            req.timeoutInterval = 30
            let (data, resp) = try await URLSession.shared.data(for: req)
            guard (resp as? HTTPURLResponse)?.statusCode == 200 else {
                throw UpdateError("GitHub answered \((resp as? HTTPURLResponse)?.statusCode ?? 0)")
            }
            let rel = UpdateRelease(try JSONDecoder().decode(UpdateRelease.GitHub.self, from: data), arch: "arm64")
            lastChecked = Date()
            available = rel.flatMap { UpdateRelease.isNewer($0.version, than: current) ? $0 : nil }
            phase = .idle
        } catch {
            phase = .idle
            if userInitiated { self.error = "Couldn't check for updates: \(error.localizedDescription)" }
            return
        }
        if let available, autoInstall, available.version != failedVersion {
            await install(available, interactive: userInitiated)
        }
    }

    /// Download, verify, swap and relaunch. `interactive` allows an administrator prompt when the app's
    /// folder isn't writable; automatic installs leave the update offered in the menu instead.
    func install(_ rel: UpdateRelease, interactive: Bool = true) async {
        guard phase == .idle else { return }
        error = nil
        phase = .downloading
        let app = Bundle.main.bundleURL.resolvingSymlinksInPath()
        do {
            let staged = try await Self.download(rel, near: app)
            phase = .installing
            if Self.canReplace(app) {
                try Self.replace(app, with: staged)
            } else if interactive {
                try Self.replaceWithAdmin(app, with: staged)
            } else {
                throw UpdateError("\(app.deletingLastPathComponent().path) isn't writable. Click Update to install with an administrator password.")
            }
            try? FileManager.default.removeItem(at: staged.deletingLastPathComponent())
            relaunch(app)
        } catch {
            failedVersion = rel.version
            self.error = (error as? UpdateError)?.message ?? error.localizedDescription
            phase = .idle
        }
    }

    private func relaunch(_ app: URL) {
        let cfg = NSWorkspace.OpenConfiguration()
        cfg.createsNewApplicationInstance = true
        NSWorkspace.shared.openApplication(at: app, configuration: cfg) { _, err in
            Task { @MainActor in
                if let err {
                    self.error = "Updated, but couldn't relaunch: \(err.localizedDescription). Quit and open LStack again."
                    self.phase = .idle
                    return
                }
                Helper.relaunching = true
                NSApp.terminate(nil)
            }
        }
    }

    // MARK: download + verify (off the main actor)

    /// Downloads and checks the release; returns the new LStack.app in a temporary folder on `app`'s volume.
    nonisolated private static func download(_ rel: UpdateRelease, near app: URL) async throws -> URL {
        let fm = FileManager.default
        let dir = try fm.url(for: .itemReplacementDirectory, in: .userDomainMask, appropriateFor: app, create: true)
        do {
            let (tmpZip, zipResp) = try await URLSession.shared.download(from: rel.zip)
            guard (zipResp as? HTTPURLResponse)?.statusCode == 200 else { throw UpdateError("Couldn't download \(rel.zipName)") }
            let zip = dir.appendingPathComponent(rel.zipName)
            try fm.moveItem(at: tmpZip, to: zip)
            let (sums, sumsResp) = try await URLSession.shared.data(from: rel.checksums)
            guard (sumsResp as? HTTPURLResponse)?.statusCode == 200,
                  let expected = UpdateRelease.checksum(for: rel.zipName, in: String(decoding: sums, as: UTF8.self)) else {
                throw UpdateError("The release has no checksum for \(rel.zipName)")
            }
            guard try sha256(zip) == expected else { throw UpdateError("Checksum mismatch for \(rel.zipName)") }

            let out = dir.appendingPathComponent("x")
            try run("/usr/bin/ditto", ["-x", "-k", zip.path, out.path])
            let new = out.appendingPathComponent("LStack.app")
            guard let info = Bundle(url: new)?.infoDictionary,
                  info["CFBundleIdentifier"] as? String == "dev.lstack.menubar",
                  info["CFBundleShortVersionString"] as? String == rel.version else {
                throw UpdateError("\(rel.zipName) doesn't contain LStack \(rel.version)")
            }
            try verifySignature(new)
            try? run("/usr/bin/xattr", ["-dr", "com.apple.quarantine", new.path])
            return new
        } catch {
            try? fm.removeItem(at: dir)
            throw error
        }
    }

    nonisolated private static func sha256(_ file: URL) throws -> String {
        let h = try FileHandle(forReadingFrom: file)
        defer { try? h.close() }
        var hasher = SHA256()
        while let chunk = try h.read(upToCount: 1 << 20), !chunk.isEmpty { hasher.update(data: chunk) }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    /// The new app must satisfy this app's designated requirement, i.e. be signed with the same certificate.
    nonisolated static func verifySignature(_ app: URL) throws {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(app as CFURL, [], &code) == errSecSuccess, let code else {
            throw UpdateError("Couldn't read the new app's signature")
        }
        var cfErr: Unmanaged<CFError>?
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate | kSecCSCheckNestedCode)
        guard SecStaticCodeCheckValidityWithErrors(code, flags, try requirement(), &cfErr) == errSecSuccess else {
            let why = cfErr.map { ($0.takeRetainedValue() as Error).localizedDescription } ?? "invalid signature"
            throw UpdateError("The update isn't signed by LStack's release certificate (\(why))")
        }
    }

    /// This app's designated requirement. Ad-hoc builds (from before releases were signed with a stable
    /// certificate) only have a per-build hash, so they accept the release certificate by name, once.
    nonisolated static func requirement() throws -> SecRequirement {
        var source = migrationRequirement
        var me: SecCode?
        var staticMe: SecStaticCode?
        var dr: SecRequirement?
        var text: CFString?
        if SecCodeCopySelf([], &me) == errSecSuccess, let me,
           SecCodeCopyStaticCode(me, [], &staticMe) == errSecSuccess, let staticMe,
           SecCodeCopyDesignatedRequirement(staticMe, [], &dr) == errSecSuccess, let dr,
           SecRequirementCopyString(dr, [], &text) == errSecSuccess, let s = text as String?,
           !s.contains("cdhash") {
            source = s
        }
        var req: SecRequirement?
        guard SecRequirementCreateWithString(source as CFString, [], &req) == errSecSuccess, let req else {
            throw UpdateError("Couldn't build the signature requirement")
        }
        return req
    }

    nonisolated static let migrationRequirement =
        #"identifier "dev.lstack.menubar" and certificate leaf[subject.CN] = "\#(signingName)""#

    // MARK: swap

    nonisolated private static func canReplace(_ app: URL) -> Bool {
        let fm = FileManager.default
        return fm.isWritableFile(atPath: app.deletingLastPathComponent().path) && fm.isWritableFile(atPath: app.path)
    }

    /// Swaps the bundles in one rename (same volume), then deletes the old one.
    nonisolated private static func replace(_ app: URL, with new: URL) throws {
        _ = try FileManager.default.replaceItemAt(app, withItemAt: new, backupItemName: nil, options: [])
    }

    nonisolated private static func replaceWithAdmin(_ app: URL, with new: URL) throws {
        let q = { (p: String) in "'" + p.replacingOccurrences(of: "'", with: "'\\''") + "'" }
        let cmd = "rm -rf \(q(app.path)) && /usr/bin/ditto \(q(new.path)) \(q(app.path))"
        let script = "do shell script \"\(cmd.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\""))\" with administrator privileges"
        var err: NSDictionary?
        NSAppleScript(source: script)?.executeAndReturnError(&err)
        if let err {
            if (err[NSAppleScript.errorNumber] as? Int) == -128 { throw UpdateError("Update cancelled") }
            throw UpdateError(err[NSAppleScript.errorMessage] as? String ?? "Couldn't replace the app")
        }
    }

    nonisolated private static func run(_ tool: String, _ args: [String]) throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: tool)
        p.arguments = args
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        try p.run()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw UpdateError("\((tool as NSString).lastPathComponent) failed (\(p.terminationStatus))") }
    }
}

struct UpdateError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}
