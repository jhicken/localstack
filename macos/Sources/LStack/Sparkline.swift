import Charts
import SwiftUI

struct Sparkline: View {
    let samples: [MetricSample]
    let value: (MetricSample) -> Double
    let color: Color
    var showAxis = false
    var format: (Double) -> String = { String(format: "%.0f", $0) }

    var body: some View {
        Chart {
            ForEach(samples, id: \.ts) { s in
                AreaMark(x: .value("Time", s.date), y: .value("Value", value(s)))
                    .interpolationMethod(.monotone)
                    .foregroundStyle(LinearGradient(colors: [color.opacity(0.35), color.opacity(0.02)], startPoint: .top, endPoint: .bottom))
                LineMark(x: .value("Time", s.date), y: .value("Value", value(s)))
                    .interpolationMethod(.monotone)
                    .foregroundStyle(color)
                    .lineStyle(StrokeStyle(lineWidth: 1.5, lineCap: .round))
            }
        }
        // The time range is spelled out under the chart (see MetricCard), so no x-axis labels here.
        .chartXAxis(.hidden)
        .chartYAxis {
            if showAxis {
                AxisMarks(position: .trailing, values: .automatic(desiredCount: 3)) { v in
                    AxisGridLine().foregroundStyle(.quaternary)
                    AxisValueLabel { if let d = v.as(Double.self) { Text(format(d)).font(.system(size: 9)) } }
                }
            }
        }
        .chartLegend(.hidden)
        .animation(.easeInOut(duration: 0.3), value: samples.count)
    }
}

extension Sparkline {
    /// How long a chart spans, in words: "45 sec", "4 min", "1 hr 10 min".
    static func span(_ seconds: TimeInterval) -> String {
        let s = max(0, Int(seconds.rounded()))
        if s < 90 { return "\(s) sec" }
        let m = (s + 30) / 60
        if m < 60 { return "\(m) min" }
        return m % 60 == 0 ? "\(m / 60) hr" : "\(m / 60) hr \(m % 60) min"
    }
}

struct MetricCard: View {
    let title: String
    let value: String
    let samples: [MetricSample]
    let pick: (MetricSample) -> Double
    let color: Color
    let format: (Double) -> String

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(title).font(.system(size: 10, weight: .semibold)).foregroundStyle(.secondary).textCase(.uppercase)
                Spacer()
                Text(value).font(.system(size: 12, weight: .semibold)).monospacedDigit()
            }
            Sparkline(samples: samples, value: pick, color: color, showAxis: true, format: format)
                .frame(height: 54)
            if let first = samples.first?.date, let last = samples.last?.date {
                let span = Sparkline.span(last.timeIntervalSince(first))
                HStack(spacing: 4) {
                    Text("\(span) ago")
                    Rectangle().fill(.quaternary).frame(height: 1)
                    Text("now")
                }
                .font(.system(size: 9))
                .foregroundStyle(.tertiary)
                .help("\(title) over the last \(span), \(first.formatted(date: .omitted, time: .shortened))–\(last.formatted(date: .omitted, time: .shortened)). The line's right end is the current value.")
            }
        }
        .padding(8)
        .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(.background.opacity(0.5)))
    }
}
