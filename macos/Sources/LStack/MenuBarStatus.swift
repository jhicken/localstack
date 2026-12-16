struct MenuBarStatus {
    let symbol: String
    let summary: String

    /// Why a service needs a look, or nil. A stopped service you didn't mark to start at boot is fine.
    static func problem(_ s: ServiceState) -> String? {
        if s.isFailed { return s.status }
        if s.isRunning && s.health == "unhealthy" { return "unhealthy" }
        if s.autostart && !s.isRunning && !s.isTransitioning && !s.isStartPending && !s.isRestarting { return "not running (starts at boot)" }
        return nil
    }

    init(connected: Bool, localName: String?, services: [ServiceState], machines: [Machine]) {
        guard connected else {
            symbol = "square.stack.3d.up.slash"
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
        symbol = needsAttention ? "exclamationmark.triangle.fill" : "square.stack.3d.up.fill"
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
