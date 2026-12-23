// The progress window (mac/DESIGN.md section 8): a row per file with its bar and result, a total,
// and Cancel, which stops the current file and leaves the rest untouched.
import AgeManagerCore
import AgeRunner
import AppKit
import SwiftUI

@MainActor
final class BatchModel: ObservableObject {
    let action: Action
    let cancellation = Cancellation()
    @Published var items: [FileItem]
    @Published var finished = false

    init(action: Action, files: [URL]) {
        self.action = action
        items = files.enumerated().map { FileItem(id: $0.offset, url: $0.element) }
    }

    func set(_ i: Int, _ st: FileState) { if items.indices.contains(i) { items[i].state = st } }
    func finish() { finished = true }

    var doneCount: Int { items.filter { $0.state.finished }.count }
    var failedCount: Int { items.filter { if case .failed = $0.state { true } else { false } }.count }
    var title: String {
        let n = items.count
        let verb = finished ? "\(action.verb)ed" : "\(action.verb)ing"
        return finished ? "\(verb) \(n - failedCount) of \(n) file\(n == 1 ? "" : "s")\(failedCount > 0 ? "; \(failedCount) failed" : "")"
                        : "\(verb) file \(min(doneCount + 1, n)) of \(n)"
    }
}

struct FileRow: View {
    let item: FileItem
    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack {
                symbol
                Text(item.name).lineLimit(1).truncationMode(.middle)
                Spacer()
            }
            switch item.state {
            case .waiting:
                Text("waiting").font(.caption).foregroundStyle(.secondary)
            case let .running(phase, done, total):
                ProgressView(value: Double(done), total: Double(total)) {
                    Text("\(phase.rawValue) \(ByteCountFormatter.string(fromByteCount: done, countStyle: .file)) of \(ByteCountFormatter.string(fromByteCount: total, countStyle: .file))")
                        .font(.caption).foregroundStyle(.secondary)
                }
            case .done(let t):
                Text(t).font(.caption).foregroundStyle(.green)
            case .failed(let t):
                Text(t).font(.caption).foregroundStyle(.red).textSelection(.enabled)
            case .skipped(let t):
                Text(t).font(.caption).foregroundStyle(.orange)
            }
        }
        .padding(.vertical, 2)
    }
    @ViewBuilder var symbol: some View {
        switch item.state {
        case .done: Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
        case .failed: Image(systemName: "xmark.circle.fill").foregroundStyle(.red)
        case .skipped: Image(systemName: "minus.circle.fill").foregroundStyle(.orange)
        case .running: Image(systemName: "arrow.triangle.2.circlepath").foregroundStyle(.blue)
        case .waiting: Image(systemName: "circle").foregroundStyle(.secondary)
        }
    }
}

struct BatchView: View {
    @ObservedObject var model: BatchModel
    let close: () -> Void
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(model.title).font(.headline)
            ProgressView(value: Double(model.doneCount), total: Double(max(model.items.count, 1)))
            List(model.items) { FileRow(item: $0) }
                .frame(minHeight: 160)
            HStack {
                Spacer()
                if model.finished {
                    Button("Close", action: close).keyboardShortcut(.defaultAction)
                } else {
                    Button("Cancel") { model.cancellation.cancel() }.keyboardShortcut(.cancelAction)
                }
            }
        }
        .padding(16)
        .frame(minWidth: 460, minHeight: 280)
    }
}

@MainActor
enum ProgressWindow {
    private static var open: [NSWindow] = []

    static func show(_ model: BatchModel) {
        let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 520, height: 340),
                         styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false)
        w.title = "Age Manager: \(model.action.verb)"
        w.isReleasedWhenClosed = false
        w.contentViewController = NSHostingController(rootView: BatchView(model: model) { [weak w] in w?.close() })
        w.center()
        open.append(w)
        NotificationCenter.default.addObserver(forName: NSWindow.willCloseNotification, object: w, queue: .main) { _ in
            MainActor.assumeIsolated {
                if !model.finished { model.cancellation.cancel() }
                open.removeAll { $0 === w }
            }
        }
        NSApp.activate(ignoringOtherApps: true)
        w.makeKeyAndOrderFront(nil)
    }
}
