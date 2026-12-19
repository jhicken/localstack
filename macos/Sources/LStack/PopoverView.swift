import Charts
import SwiftUI

struct PopoverView: View {
    @Environment(AppStore.self) private var store
    @Environment(\.openWindow) private var openWindow
    @State private var listHeight: CGFloat = 0
    @State private var contentHeight: CGFloat = 0

    var body: some View {
        VStack(spacing: 0) {
            header
            if store.connected, let sys = store.system, !sys.samples.isEmpty {
                SystemCard(info: sys)
                    .padding(.horizontal, 8)
                    .padding(.bottom, 8)
            }
            updateBanner
            daemonBanner
            diskAccessBanner
            cmuxBanner
            reviewBanner
            Divider().opacity(0.5)
            if !store.connected {
                disconnected
            } else if store.services.isEmpty, store.machines.isEmpty {
                empty
            } else {
                ScrollView {
                    VStack(spacing: 5) {
                        if store.machines.isEmpty {
                            localServices
                            // This Mac's load is the card at the top of the menu.
                            ProcessList(processes: store.processes, key: Self.localKey)
                        } else {
                            // Each machine is a group: its header carries a load / busy-processes chip, and
                            // everything that belongs to it is indented under a rail.
                            machineGroup(Self.localKey,
                                         header: MachineHeader(name: store.localName ?? "This Mac", status: "online", detail: "this Mac",
                                                               services: store.services, busy: store.processes.count),
                                         system: nil, processes: store.processes) {
                                localServices
                            }
                            ForEach(store.machines) { m in
                                machineGroup(m.name,
                                             header: MachineHeader(name: m.title, status: m.status,
                                                                   detail: m.online ? (m.canControl ? (m.isPaasalong ? "Paasalong" : nil) : "view only") : (m.status == "repair" ? "pair again in Settings" : (m.error ?? m.status)),
                                                                   help: m.linkDescription, services: m.services,
                                                                   system: m.online ? m.system : nil, busy: (m.processes ?? []).count),
                                             system: m.online ? m.system : nil, processes: m.processes ?? []) {
                                    ForEach(m.services ?? []) { s in
                                        ServiceRow(service: s)
                                    }
                                    if m.online, (m.services ?? []).isEmpty {
                                        Text("No services").font(.system(size: 11)).foregroundStyle(.secondary)
                                            .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 10)
                                    }
                                }
                                .padding(.top, 6)
                            }
                        }
                    }
                    .padding(8)
                    .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { listHeight = $0 }
                }
                // A ScrollView has no reliable ideal height, which left the menu bar window taller than
                // its content (blank space above/below a short list). Size it to the measured list.
                .frame(height: min(max(listHeight, 60), 520))
                .scrollBounceBehavior(.basedOnSize)
            }
            if let toast = store.toast {
                Text(toast)
                    .font(.caption)
                    .foregroundStyle(.white)
                    .padding(.horizontal, 10).padding(.vertical, 6)
                    .frame(maxWidth: .infinity)
                    .background(Color.red.opacity(0.85))
                    .transition(.move(edge: .bottom).combined(with: .opacity))
            }
            Divider().opacity(0.5)
            footer
        }
        .frame(width: 400)
        .fixedSize(horizontal: false, vertical: true)
        .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { contentHeight = $0 }
        // The window catches up to a new content height a frame late (see MenuWindowSizer). Pin the
        // content to the top so that frame only shows spare space at the bottom instead of the whole
        // menu (header included) jumping down and back.
        .frame(maxHeight: .infinity, alignment: .top)
        // The menu's translucent material washes out text over light wallpapers; a mostly opaque layer
        // keeps some of the blur while giving the content enough contrast.
        .background(Color(nsColor: .windowBackgroundColor).opacity(0.72))
        .background(MenuWindowSizer(height: contentHeight))
        .background(LiveWindowReporter(store: store))
        .animation(.snappy(duration: 0.25), value: store.toast)
        .animation(.snappy(duration: 0.25), value: store.cmuxDenied)
        .onAppear { Task { await store.refreshSettings() } }
    }

    /// Machines whose section is folded away (newline-separated names; this Mac is `localKey`).
    @AppStorage("lstack.collapsedMachines") private var collapsedRaw = ""
    /// Machines whose load / busy-processes panel is open. Closed by default so the header stays compact.
    @AppStorage("lstack.machineInfoOpen") private var infoOpenRaw = ""
    private static let localKey = "@local"

    private func isCollapsed(_ key: String) -> Bool { collapsedRaw.split(separator: "\n").contains { $0 == key } }
    private func isInfoOpen(_ key: String) -> Bool { infoOpenRaw.split(separator: "\n").contains { $0 == key } }

    private func toggle(_ key: String) {
        collapsedRaw = Self.toggled(key, in: collapsedRaw)
    }

    private func toggleInfo(_ key: String) {
        withAnimation(.snappy(duration: 0.2)) {
            if isCollapsed(key) {
                // The chip on a folded machine unfolds it with the panel showing.
                collapsedRaw = Self.toggled(key, in: collapsedRaw)
                if !isInfoOpen(key) { infoOpenRaw = Self.toggled(key, in: infoOpenRaw) }
            } else {
                infoOpenRaw = Self.toggled(key, in: infoOpenRaw)
            }
        }
    }

    private static func toggled(_ key: String, in raw: String) -> String {
        var set = raw.split(separator: "\n").map(String.init).filter { !$0.isEmpty }
        if let i = set.firstIndex(of: key) { set.remove(at: i) } else { set.append(key) }
        return set.joined(separator: "\n")
    }

    @ViewBuilder private var localServices: some View {
        ForEach(store.services) { s in
            ServiceRow(service: s)
        }
        ForEach(store.configErrors, id: \.self) { e in
            Label(e, systemImage: "exclamationmark.triangle.fill")
                .font(.caption)
                .foregroundStyle(.orange)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(8)
        }
    }

    /// A machine's header, then (indented under a rail) its load / busy-processes panel and its services.
    private func machineGroup<Content: View>(_ key: String, header: MachineHeader, system: MachineSystem?, processes: [ProcInfo],
                                             @ViewBuilder content: () -> Content) -> some View {
        let collapsed = isCollapsed(key)
        let infoOpen = isInfoOpen(key)
        var header = header
        header.collapsed = collapsed
        header.infoOpen = infoOpen && !collapsed
        header.toggle = { withAnimation(.snappy(duration: 0.2)) { toggle(key) } }
        header.toggleInfo = { toggleInfo(key) }
        return VStack(alignment: .leading, spacing: 5) {
            header
            if !collapsed {
                VStack(spacing: 5) {
                    if infoOpen { MachineDetails(system: system, processes: processes) }
                    content()
                }
                .modifier(MachineRail())
            }
        }
    }

    private var header: some View {
        HStack(alignment: .center, spacing: 10) {
            AppIconView(size: 30)
            VStack(alignment: .leading, spacing: 1) {
                Text("LStack").font(.system(size: 14, weight: .bold))
                Text(subtitle).font(.system(size: 11)).foregroundStyle(.secondary)
            }
            Spacer()
            IconButton(icon: "plus", help: "Add service") {
                openWindow(id: "add")
                bringToFront()
            }
            .disabled(!store.connected)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
    }

    @ViewBuilder private var updateBanner: some View {
        let u = store.updater
        if u.showBanner, let rel = u.available {
            let busy = u.phase == .downloading || u.phase == .installing
            Banner(icon: "arrow.down.circle.fill", tint: u.error == nil ? .blue : .orange,
                   text: busy ? "Updating LStack to \(rel.version)…"
                       : u.error.map { "Couldn't update to \(rel.version): \($0)" } ?? "LStack \(rel.version) is available (you have \(u.current)).",
                   action: busy ? "Updating…" : "Update", perform: { Task { await u.install(rel) } },
                   dismiss: u.dismissBanner, dismissHelp: "Hide this version (Settings → General still offers it)")
                .disabled(busy)
        }
    }

    @ViewBuilder private var daemonBanner: some View {
        if let why = store.daemonOutdated {
            Banner(icon: "arrow.triangle.2.circlepath", tint: .orange,
                   text: store.restartingDaemon ? "Updating the background service…" : "\(why.prefix(1).uppercased() + why.dropFirst()). Update it to finish updating" + (store.daemonKeepsScripts ? " (scripts keep running)." : " (scripts restart)."),
                   action: "Update", perform: store.updateDaemon,
                   dismiss: { store.daemonOutdated = nil })
        }
    }

    @ViewBuilder private var diskAccessBanner: some View {
        if store.connected, !store.hasDiskAccess, !store.diskAccessDismissed {
            Banner(icon: "lock.shield.fill", tint: .orange,
                   text: store.holdingForDiskAccess
                       ? "LStack is waiting for Full Disk Access before it updates its background service and restarts your services. Scripts can't use the 1Password CLI (op) or other apps' data without it."
                       : "Scripts can't use the 1Password CLI (op) or other apps' data until LStack has Full Disk Access.",
                   action: "Grant Access…", perform: store.requestDiskAccess,
                   dismiss: { store.diskAccessDismissed = true })
        }
    }

    /// Services whose env files have 1Password references waiting; hidden until the set changes.
    @State private var hiddenReviews: Set<String> = []

    @ViewBuilder private var reviewBanner: some View {
        let pending = store.pendingReviews.map(\.name)
        if store.connected, !pending.isEmpty, Set(pending) != hiddenReviews {
            Banner(icon: "key.horizontal.fill", tint: .blue,
                   text: "Env file secrets to review: \(pending.joined(separator: ", "))",
                   action: "Review…", perform: {
                       if let s = store.pendingReviews.first, s.secretsPending?.onlyStored == true {
                           openWindow(id: "service", value: EditorTarget(service: s.name, tab: .environment))
                       } else {
                           openWindow(id: "op-review", value: pending[0])
                       }
                       bringToFront()
                   },
                   dismiss: { hiddenReviews = Set(pending) },
                   dismissHelp: "Hide (the services still show a badge)")
        }
    }

    @ViewBuilder private var cmuxBanner: some View {
        if let d = store.cmuxDenied {
            CmuxBanner(denial: d)
        }
    }

    private var subtitle: String {
        guard store.connected else { return "daemon offline" }
        if !store.machines.isEmpty {
            let all = store.allServices
            let r = all.filter(\.isRunning).count
            let online = store.machines.filter(\.online).count + 1
            let macs = store.machines.contains(where: \.isPaasalong) ? "machines" : "Macs"
            return "\(r)/\(all.count) running · \(online)/\(store.machines.count + 1) \(macs) online"
        }
        let r = store.running.count
        let f = store.failedCount
        var parts = ["\(r) running"]
        let stopped = store.services.count - r - f
        if stopped > 0 { parts.append("\(max(stopped, 0)) stopped") }
        if f > 0 { parts.append("\(f) failing") }
        return parts.joined(separator: " · ")
    }

    private var disconnected: some View {
        VStack(spacing: 10) {
            Image(systemName: "bolt.horizontal.circle")
                .font(.system(size: 34, weight: .light))
                .foregroundStyle(.secondary)
            Text(store.everConnected ? "Lost connection to the daemon" : "The lstack daemon isn't running")
                .font(.system(size: 13, weight: .semibold))
            Text("The daemon supervises your services. Turn on “Start at login” in Settings to keep it running.")
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Button {
                store.startDaemon()
            } label: {
                if store.startingDaemon { ProgressView().controlSize(.small) } else { Text("Start Daemon") }
            }
            .buttonStyle(.borderedProminent)
            .disabled(store.startingDaemon)
        }
        .padding(24)
        .frame(maxWidth: .infinity)
    }

    private var empty: some View {
        VStack(spacing: 8) {
            Image(systemName: "tray")
                .font(.system(size: 30, weight: .light))
                .foregroundStyle(.secondary)
            Text("No services yet").font(.system(size: 13, weight: .semibold))
            Text("Add scripts, Docker containers or Compose stacks\nand choose which start at login.")
                .font(.system(size: 11)).foregroundStyle(.secondary).multilineTextAlignment(.center)
            Button("Add Service") {
                openWindow(id: "add")
                bringToFront()
            }
            .buttonStyle(.borderedProminent)
        }
        .padding(24)
        .frame(maxWidth: .infinity)
    }

    private var footer: some View {
        HStack(spacing: 2) {
            // Two dashboards side by side: the terminal UI, and the web one when remote access is on.
            FooterButton(icon: "terminal", title: "Terminal") { store.openDashboard() }
                .disabled(!store.connected)
                .help("Open the terminal dashboard (lstack top)")
            if store.webAvailable {
                FooterButton(icon: "globe", title: "Web") { store.openWeb() }
                    .help("Open the web dashboard in your browser")
            }
            FooterButton(icon: "folder", title: "Config") { store.revealConfig() }
            Spacer()
            FooterButton(icon: "gearshape", title: "Settings") {
                openWindow(id: "setup")
                bringToFront()
            }
            FooterButton(icon: "power", title: "Quit") { NSApp.terminate(nil) }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
    }
}

private struct Banner: View {
    let icon: String
    let tint: Color
    let text: String
    let action: String
    let perform: () -> Void
    let dismiss: () -> Void
    var dismissHelp = "Hide (you can still grant it in Settings)"

    var body: some View {
        HStack(alignment: .center, spacing: 8) {
            Image(systemName: icon).foregroundStyle(tint).font(.system(size: 14))
            Text(text).font(.system(size: 11)).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 4)
            Button(action, action: perform).controlSize(.small)
            Button(action: dismiss) {
                Image(systemName: "xmark").font(.system(size: 9, weight: .bold)).foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
            .help(dismissHelp)
        }
        .padding(8)
        .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(tint.opacity(0.12)))
        .padding(.horizontal, 8)
        .padding(.bottom, 8)
    }
}

private struct FooterButton: View {
    let icon: String
    let title: String
    let action: () -> Void
    @State private var hover = false

    var body: some View {
        Button(action: action) {
            Label(title, systemImage: icon)
                .font(.system(size: 11, weight: .medium))
                .padding(.horizontal, 8).padding(.vertical, 5)
                .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(hover ? Color.primary.opacity(0.08) : .clear))
        }
        .buttonStyle(.plain)
        .foregroundStyle(.secondary)
        .onHover { hover = $0 }
    }
}

/// cmux refused LStack (its socket only trusts processes started inside cmux).
private struct CmuxBanner: View {
    @Environment(AppStore.self) private var store
    let denial: CmuxDenial
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: "hand.raised.fill").foregroundStyle(.orange).font(.system(size: 14))
                VStack(alignment: .leading, spacing: 2) {
                    Text("cmux blocked LStack").font(.system(size: 11, weight: .semibold))
                    Text("cmux only accepts commands from its own terminals. Allow LStack with a socket password (kept in LStack's secret store; you can change it in cmux Settings any time).")
                        .font(.system(size: 10)).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    if let error { Text(error).font(.system(size: 10)).foregroundStyle(.red) }
                }
                Spacer(minLength: 0)
                Button { store.cmuxDenied = nil } label: {
                    Image(systemName: "xmark").font(.system(size: 9, weight: .bold)).foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            }
            HStack(spacing: 6) {
                Spacer()
                Button("Use Terminal") { store.useTerminalInstead() }
                Button {
                    busy = true
                    Task {
                        error = await store.fixCmux()
                        busy = false
                    }
                } label: {
                    if busy { ProgressView().controlSize(.mini) } else { Text("Allow LStack") }
                }
                .buttonStyle(.borderedProminent)
                .disabled(busy)
            }
            .controlSize(.small)
        }
        .padding(8)
        .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Color.orange.opacity(0.12)))
        .padding(.horizontal, 8)
        .padding(.bottom, 8)
    }
}

struct MachineHeader: View {
    let name: String
    let status: String
    let detail: String?
    /// Extra tooltip line (e.g. how the link travels).
    var help: String? = nil
    var services: [ServiceState]? = nil
    /// Whole-machine load, summarised on the chip (other Macs; this Mac's is the card at the top).
    var system: MachineSystem? = nil
    /// Busy processes that aren't LStack services.
    var busy = 0
    var collapsed = false
    /// Whether the load / busy-processes panel under the header is open.
    var infoOpen = false
    var toggle: () -> Void = {}
    /// Set to show the chip that opens the load / busy-processes panel.
    var toggleInfo: (() -> Void)? = nil

    var body: some View {
        HStack(spacing: 6) {
            Button(action: toggle) {
                HStack(spacing: 6) {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 8, weight: .bold))
                        .foregroundStyle(.tertiary)
                        .rotationEffect(.degrees(collapsed ? 0 : 90))
                        .frame(width: 8)
                    Circle().fill(color).frame(width: 7, height: 7)
                    Text(name).font(.system(size: 12, weight: .semibold)).lineLimit(1).layoutPriority(1)
                    if let detail { Text(detail).font(.system(size: 10)).foregroundStyle(.secondary).lineLimit(1).truncationMode(.tail) }
                    Spacer(minLength: 4)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("\(name): \(colorReason)\(help.map { " · \($0)" } ?? "") — click to \(collapsed ? "expand" : "collapse")")
            if let toggleInfo, let chip = loadSummary {
                Button(action: toggleInfo) {
                    HStack(spacing: 4) {
                        Image(systemName: "gauge.with.dots.needle.33percent").font(.system(size: 9))
                        Text(chip).font(.system(size: 10)).monospacedDigit().lineLimit(1)
                    }
                    .padding(.horizontal, 6).padding(.vertical, 2)
                    .foregroundStyle(infoOpen ? Color.primary : Color.secondary)
                    .background(Capsule().fill(Color.primary.opacity(infoOpen ? 0.14 : 0.06)))
                    .contentShape(Capsule())
                }
                .buttonStyle(.plain)
                .fixedSize()
                .help(infoOpen ? "Hide \(name)'s load and busy processes" : "Show \(name)'s load and busy processes")
            }
            if let serviceSummary {
                Text(serviceSummary).font(.system(size: 10)).foregroundStyle(.tertiary).monospacedDigit()
                    .help("\(serviceSummary) services running")
            }
        }
        .padding(.leading, 6)
        .padding(.trailing, 10)
        .padding(.vertical, 3)
    }

    var serviceSummary: String? {
        services.map { "\($0.filter(\.isRunning).count) of \($0.count)" }
    }

    /// Compact load for the header chip, e.g. "CPU 12% · MEM 63% · 3 busy"; nil when there's nothing to show.
    var loadSummary: String? {
        var parts: [String] = []
        if let last = system?.samples?.last {
            parts.append("CPU \(Fmt.pct(last.cpu))")
            if let t = system?.memTotal, t > 0 { parts.append("MEM \(Fmt.pct(last.mem / t * 100))") }
        }
        if busy > 0 { parts.append("\(busy) busy") }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    /// What the dot's color means, for the tooltip.
    var colorReason: String {
        switch status {
        case "online":
            let problems = (services ?? []).compactMap { s in MenuBarStatus.problem(s).map { "\(s.name): \($0)" } }
            if problems.isEmpty { return "connected, nothing needs attention" }
            let shown = problems.prefix(3).joined(separator: "; ")
            return "orange, needs attention — \(shown)\(problems.count > 3 ? "; and \(problems.count - 3) more" : "")"
        case "connecting": return "yellow, connecting (trying to reach this Mac)"
        case "unauthorized": return "red, this Mac rejected the pairing; pair it again"
        case "repair": return "orange, the pairing needs repair"
        case "offline": return "gray, offline (can't reach this Mac)"
        default: return status
        }
    }

    var color: Color {
        switch status {
        case "online": return services?.contains(where: { MenuBarStatus.problem($0) != nil }) == true ? .orange : .green
        case "connecting": return .yellow
        case "unauthorized": return .red
        case "repair": return .orange
        default: return .gray
        }
    }
}

/// Indents a machine's contents under a thin vertical line that starts at its header's chevron,
/// so it's clear what belongs to which machine.
struct MachineRail: ViewModifier {
    func body(content: Content) -> some View {
        content
            .padding(.leading, 14)
            .overlay(alignment: .leading) {
                Capsule().fill(Color.primary.opacity(0.13)).frame(width: 2).padding(.leading, 9)
            }
    }
}

/// The panel a machine header's load chip opens: whole-machine load (other Macs) and busy processes.
struct MachineDetails: View {
    let system: MachineSystem?
    let processes: [ProcInfo]

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            if let system, !(system.samples ?? []).isEmpty { MachineLoadRow(system: system) }
            if !processes.isEmpty {
                Text("Busy processes").font(.system(size: 9, weight: .semibold)).textCase(.uppercase)
                    .foregroundStyle(.secondary).padding(.horizontal, 10).padding(.top, 2)
                BusyProcessRows(processes: processes).padding(.horizontal, 10)
            }
        }
        .padding(.bottom, 4)
    }
}

/// Another Mac's whole-machine load, styled like a service row: values plus CPU / memory sparklines.
struct MachineLoadRow: View {
    let system: MachineSystem
    @AppStorage(SystemCard.servicesOnlyKey) private var servicesOnly = false

    private var samples: [SystemSample] { Array((system.samples ?? []).suffix(120)) }
    private var last: SystemSample? { samples.last }
    private var memPct: Double? {
        guard let last, let t = system.memTotal, t > 0 else { return nil }
        return last.mem / t * 100
    }

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "desktopcomputer").font(.system(size: 13)).foregroundStyle(.secondary).frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                Text(servicesOnly ? "Services" : "Load").font(.system(size: 12, weight: .medium))
                Text(meta).font(.system(size: 10)).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 6)
            if servicesOnly {
                metric("CPU", Fmt.pct(last?.lsCpu), \.lsCpu, .green, max: nil)
                metric("MEM", Fmt.bytes(last?.lsMem), \.lsMem, .blue, max: nil)
            } else {
                metric("CPU", Fmt.pct(last?.cpu), \.cpu, .green, max: nil)
                metric("MEM", memPct.map { Fmt.pct($0) } ?? Fmt.bytes(last?.mem), \.mem, .blue, max: system.memTotal)
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(Color.primary.opacity(0.04)))
        .help(servicesOnly ? "What LStack services use on that machine (whole-machine load hidden — toggle with the eye on this Mac's load card). CPU is % of all cores." : "Whole-machine load. CPU is % of all cores; memory is in use vs. total RAM.")
    }

    private var meta: String {
        [system.cores.map { "\($0) cores" }, system.memTotal.map { "\(Fmt.gb($0)) RAM" }].compactMap { $0 }.joined(separator: " · ")
    }

    private func metric(_ label: String, _ value: String, _ key: KeyPath<SystemSample, Double>, _ color: Color, max cap: Double?) -> some View {
        VStack(alignment: .trailing, spacing: 2) {
            HStack(spacing: 3) {
                Text(label).font(.system(size: 9, weight: .semibold)).foregroundStyle(.secondary)
                Text(value).font(.system(size: 11, weight: .semibold)).monospacedDigit()
            }
            Chart {
                ForEach(samples, id: \.ts) { s in
                    AreaMark(x: .value("Time", s.date), y: .value("V", s[keyPath: key]))
                        .interpolationMethod(.monotone)
                        .foregroundStyle(LinearGradient(colors: [color.opacity(0.35), color.opacity(0.02)], startPoint: .top, endPoint: .bottom))
                    LineMark(x: .value("Time", s.date), y: .value("V", s[keyPath: key]))
                        .interpolationMethod(.monotone)
                        .foregroundStyle(color)
                        .lineStyle(StrokeStyle(lineWidth: 1.2, lineCap: .round))
                }
            }
            .chartXAxis(.hidden)
            .chartYAxis(.hidden)
            .chartLegend(.hidden)
            .chartYScale(domain: 0...yMax(key, cap))
            .frame(width: 64, height: 16)
        }
    }

    private func yMax(_ key: KeyPath<SystemSample, Double>, _ cap: Double?) -> Double {
        if let cap, cap > 0 { return cap }
        let peak = samples.map { $0[keyPath: key] }.max() ?? 0
        return min(Swift.max(peak * 1.25, 10), 100)
    }
}

/// This Mac's busy processes that aren't LStack services (over the thresholds in Settings → Monitoring),
/// when no other Macs are paired. Folding is remembered.
struct ProcessList: View {
    let processes: [ProcInfo]
    @AppStorage private var open: Bool

    init(processes: [ProcInfo], key: String) {
        self.processes = processes
        _open = AppStorage(wrappedValue: true, "lstack.procs.\(key)")
    }

    var body: some View {
        if !processes.isEmpty {
            VStack(alignment: .leading, spacing: 4) {
                Button { withAnimation(.snappy(duration: 0.2)) { open.toggle() } } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "chevron.right").font(.system(size: 8, weight: .bold))
                            .rotationEffect(.degrees(open ? 90 : 0))
                        Text("Other busy processes").font(.system(size: 10, weight: .semibold)).textCase(.uppercase)
                        Spacer()
                        Text("\(processes.count) busy").font(.system(size: 10)).foregroundStyle(.tertiary)
                    }
                    .foregroundStyle(.secondary)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .padding(.horizontal, 10)
                if open { BusyProcessRows(processes: processes).padding(.horizontal, 10) }
            }
            .padding(.top, 6)
            .padding(.bottom, 2)
        }
    }
}

/// Busy processes, the first few with a "Show all" link.
struct BusyProcessRows: View {
    let processes: [ProcInfo]
    @State private var all = false
    private static let collapsed = 5

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            ForEach(all ? processes : Array(processes.prefix(Self.collapsed))) { p in
                HStack(spacing: 8) {
                    Text(p.name).font(.system(size: 11)).lineLimit(1).truncationMode(.middle)
                    Text(verbatim: String(p.pid)).font(.system(size: 9)).foregroundStyle(.tertiary).monospacedDigit()
                    Spacer()
                    Text(Fmt.pct(p.cpu)).frame(width: 46, alignment: .trailing)
                    Text(Fmt.bytes(p.mem)).frame(width: 64, alignment: .trailing).foregroundStyle(.secondary)
                    Text((p.net ?? 0) > 0 ? Fmt.rate(p.net) : "")
                        .frame(width: 62, alignment: .trailing).foregroundStyle(.secondary)
                }
                .font(.system(size: 10.5)).monospacedDigit()
            }
            if processes.count > Self.collapsed {
                Button(all ? "Show fewer" : "Show all \(processes.count)") { withAnimation(.snappy(duration: 0.2)) { all.toggle() } }
                    .buttonStyle(.link).font(.system(size: 10))
            }
        }
    }
}
