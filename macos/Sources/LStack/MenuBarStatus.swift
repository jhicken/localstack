import AppKit

struct MenuBarStatus {
    let symbol: String
    /// Show the warning badge on the menu bar icon.
    let needsAttention: Bool
    let summary: String

    /// Why a service needs a look, or nil. A stopped service you didn't mark to start at boot is fine.
    static func problem(_ s: ServiceState) -> String? {
        if s.isFailed { return s.status }
        if s.isRunning && s.health == "unhealthy" { return s.healthReason.map { "unhealthy (\($0))" } ?? "unhealthy" }
        if s.autostart && !s.isRunning && !s.isTransitioning && !s.isStartPending && !s.isRestarting { return "not running (starts at boot)" }
        return nil
    }

    init(connected: Bool, localName: String?, services: [ServiceState], machines: [Machine]) {
        guard connected else {
            symbol = "square.stack.3d.up.slash"
            needsAttention = false
            summary = "LStack: daemon offline\nMonitoring status unavailable"
            return
        }

        let here = localName ?? "This Mac"
        var running = services.filter(\.isRunning).count
        var total = services.count
        var lines = ["\(here): \(running) of \(total) running"]
        var problems = services.compactMap { s in Self.problem(s).map { "\(s.name) on \(here): \($0)" } }
        var unavailable = false

        for machine in machines {
            guard machine.online else {
                unavailable = true
                lines.append("\(machine.name): \(machine.status); service status unavailable")
                continue
            }
            guard let services = machine.services else {
                unavailable = true
                lines.append("\(machine.name): waiting for service status")
                continue
            }
            let up = services.filter(\.isRunning).count
            running += up
            total += services.count
            problems += services.compactMap { s in Self.problem(s).map { "\(s.name) on \(machine.name): \($0)" } }
            lines.append("\(machine.name): \(up) of \(services.count) running")
        }

        let needsAttention = unavailable || !problems.isEmpty
        self.needsAttention = needsAttention
        symbol = "square.stack.3d.up.fill"
        let headline = needsAttention ? "attention needed"
            : total == 0 ? "no services"
            : running == total ? "all services running"
            : "nothing needs attention"
        var out = ["LStack: \(headline)", "\(running) of \(total) services running\(unavailable ? " on reporting Macs" : "")"] + lines
        if !problems.isEmpty {
            out.append("Needs attention:")
            out += problems.prefix(5).map { "• \($0)" }
            if problems.count > 5 { out.append("• and \(problems.count - 5) more") }
        }
        summary = out.joined(separator: "\n")
    }
}

/// The menu bar icon: the LStack symbol, with a small warning triangle cut into its corner when something
/// needs attention. A template image, so it follows the menu bar's light/dark appearance.
enum MenuBarIcon {
    @MainActor private static var cache: [String: NSImage] = [:]

    @MainActor
    static func image(symbol: String, badge: Bool) -> NSImage {
        let key = "\(symbol)|\(badge)"
        if let img = cache[key] { return img }
        let cfg = NSImage.SymbolConfiguration(pointSize: 14, weight: .regular)
        guard let base = NSImage(systemSymbolName: symbol, accessibilityDescription: "LStack")?.withSymbolConfiguration(cfg) else {
            return NSImage()
        }
        guard badge, let tri = NSImage(systemSymbolName: "exclamationmark.triangle.fill", accessibilityDescription: nil)?
            .withSymbolConfiguration(.init(pointSize: 9, weight: .bold)) else {
            base.isTemplate = true
            cache[key] = base
            return base
        }
        let size = NSSize(width: base.size.width + 3, height: base.size.height + 1)
        let img = NSImage(size: size, flipped: false) { rect in
            base.draw(in: NSRect(x: 0, y: 1, width: base.size.width, height: base.size.height))
            let t = NSRect(x: rect.maxX - tri.size.width, y: 0, width: tri.size.width, height: tri.size.height)
            // Clear a margin around the badge so it reads as separate from the stack.
            NSGraphicsContext.current?.compositingOperation = .destinationOut
            NSBezierPath(ovalIn: t.insetBy(dx: -2, dy: -2)).fill()
            NSGraphicsContext.current?.compositingOperation = .sourceOver
            tri.draw(in: t)
            return true
        }
        img.isTemplate = true
        img.accessibilityDescription = "LStack — needs attention"
        cache[key] = img
        return img
    }
}
