// Actions.swift: running `bin/gui-hog` and quitting apps (D4, G1-G4). Process with an executableURL and an arguments array only: no shell, no network,
// no listening socket (J2). The dialog quits and force-quits through NSRunningApplication (never AppleScript by bundle id, which hits every instance
// that shares it), and only after `gui-hog vet` exits 0 AND its own identity re-check passes on the very process it is about to signal.
import AppKit
import Foundation

struct Config {
    var stateDir = ""
    var python = "/usr/bin/python3"
    var guiHog = ""
    var demo = false
    var manual = false
    var statusOnly = false   // PR 3c (E5): the menu-bar item, no window
}

struct VetResult {
    var code: Int32
    var reason: String
}

final class Runner {
    let cfg: Config
    private let demoLock = NSLock()
    private var demoUserExceptions: [ExceptionItem] = [
        ExceptionItem(kind: .bundleId, value: "com.example.demo.excluded"),
    ]
    init(_ cfg: Config) { self.cfg = cfg }

    /// Run `python3 bin/gui-hog ARGS` and wait (at most `timeout` s). Returns the exit status and stdout, or nil when it cannot be started.
    func gui(_ args: [String], timeout: TimeInterval = 20) -> (status: Int32, out: String)? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: cfg.python)
        p.arguments = [cfg.guiHog] + args
        var env = ProcessInfo.processInfo.environment
        env["LW_STATE_DIR"] = cfg.stateDir
        p.environment = env
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        p.standardInput = FileHandle.nullDevice
        do { try p.run() } catch { return nil }
        // Drain stdout concurrently while the child runs so output larger than the kernel pipe buffer (e.g. a large exceptions list) never deadlocks.
        var outData = Data()
        let readDone = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            outData = pipe.fileHandleForReading.readDataToEndOfFile()
            readDone.signal()
        }
        let deadline = Date().addingTimeInterval(timeout)
        while p.isRunning && Date() < deadline { Thread.sleep(forTimeInterval: 0.05) }
        if p.isRunning { p.terminate(); return (-2, "") }   // -2: cut off at the timeout (told apart from "could not start" = nil; no shared state between concurrent calls)
        guard readDone.wait(timeout: .now() + 2) == .success else { return (-2, "") }
        return (p.terminationStatus, String(decoding: outData, as: UTF8.self))
    }

    /// The Python core's verdict on this row (D4a): 0 allowed, 3 protected or part of a build, 4 identity changed, 5 hosts a build or terminal, 6 gone or ps failed.
    func vet(_ r: Row) -> VetResult {
        if cfg.demo { return VetResult(code: 0, reason: "demo") }
        guard let res = gui(vetArgv(r), timeout: 45) else { return VetResult(code: 6, reason: "the check did not run") }
        var reason = ""
        if let d = res.out.data(using: .utf8), let o = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] { reason = sanitize(o["reason"] as? String ?? "", limit: 100) }
        return VetResult(code: res.status, reason: reason)
    }

    /// Freeze one app (PR 3c). The Python core does every check again, live: identity, protected list, build hosts, the sampler running. Exit 0 is frozen;
    /// 3 protected, 4 identity changed, 5 hosts a build, 6 Freeze turned off, 8 the sampler is not loaded, 9 refused. `reason` is cleaned text.
    func freeze(_ r: Row, minutes: Int?) -> VetResult {
        if cfg.demo { return VetResult(code: 0, reason: "demo") }
        guard let res = gui(freezeArgv(r, minutes: minutes), timeout: 120) else { return VetResult(code: 6, reason: "the freeze did not run") }
        // 10: no answer in time (SIGTERM makes the Python side roll back what it stopped; the Frozen list shows what is left)
        if res.status == -2 { return VetResult(code: 10, reason: "no answer in time") }
        var reason = ""
        if let d = res.out.data(using: .utf8), let o = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] { reason = sanitize(o["reason"] as? String ?? "", limit: 100) }
        return VetResult(code: res.status, reason: reason)
    }

    /// The frozen entries and their root pids (`gui-hog frozen --json`), or nil when the call failed.
    func frozen() -> (entries: [FrozenEntry], roots: Set<Int>)? {
        if cfg.demo { return ([], []) }
        guard let res = gui(frozenArgv(), timeout: 10), res.status == 0, let data = res.out.data(using: .utf8), let e = parseFrozen(data) else { return nil }
        return (e, parseFrozenRoots(data))
    }

    /// Resume what is due (and orphaned): the dialog's and the menu-bar item's own clock. Quiet; the result is read from `frozen` afterwards.
    func thawDue(by: String) { if !cfg.demo { _ = gui(thawDueArgv(by: by), timeout: 60) } }

    /// Resume one entry (`id`) or all of them (nil). Resuming is always allowed: it can only undo a freeze.
    func resume(_ id: String?, by: String) -> Bool {
        if cfg.demo { return true }
        return gui(id.map { resumeArgv($0, by: by) } ?? resumeAllArgv(by: by), timeout: 40)?.status == 0
    }

    func log(_ event: String, _ r: Row?) { if !cfg.demo { _ = gui(logArgv(event, r), timeout: 5) } }

    /// List user, built-in, and hard-floor protected exceptions (`gui-hog exceptions list --json`).
    func listExceptions() -> ExceptionsList? {
        if cfg.demo {
            demoLock.lock()
            let userCopy = demoUserExceptions
            demoLock.unlock()
            return ExceptionsList(localPath: "~/.config/load-watch/gui-hog.toml (demo)", shippedPath: "config/gui-hog.toml (demo)",
                                  localError: nil, user: userCopy,
                                  shipped: [ExceptionItem(kind: .bundleIdPrefix, value: "org.pqrs.Karabiner"),
                                            ExceptionItem(kind: .bundleId, value: "sh.paseo.desktop")],
                                  hardBundleIds: ["com.apple.dock", "com.apple.finder"], hardPathPrefixes: ["/System", "/usr"])
        }
        guard let res = gui(exceptionsListArgv(), timeout: 10), res.status == 0, let data = res.out.data(using: .utf8) else { return nil }
        return parseExceptions(data)
    }

    /// Add one user exception to `~/.config/load-watch/gui-hog.toml`.
    func addException(kind: ExceptionKind, value: String) -> VetResult {
        if cfg.demo {
            let v = sanitize(value.trimmingCharacters(in: .whitespacesAndNewlines), limit: 512)
            if v.isEmpty { return VetResult(code: 2, reason: "value is empty") }
            demoLock.lock()
            defer { demoLock.unlock() }
            if !demoUserExceptions.contains(where: { $0.kind == kind && $0.value.lowercased() == v.lowercased() }) {
                demoUserExceptions.append(ExceptionItem(kind: kind, value: v))
            }
            return VetResult(code: 0, reason: "")
        }
        guard let res = gui(exceptionsAddArgv(kind: kind, value: value), timeout: 10) else { return VetResult(code: 1, reason: "could not run gui-hog") }
        var reason = ""
        if let d = res.out.data(using: .utf8), let o = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] {
            reason = sanitize(o["reason"] as? String ?? "", limit: 120)
            if res.status == 0 && reason.isEmpty {
                let added = (o["added"] as? [Any]) ?? []
                let present = (o["already_present"] as? [Any]) ?? []
                let shipped = (o["already_shipped"] as? [Any]) ?? []
                if added.isEmpty && !shipped.isEmpty { reason = "already built-in" }
                else if added.isEmpty && !present.isEmpty { reason = "already in exceptions" }
            }
        }
        return VetResult(code: res.status, reason: reason)
    }

    /// Remove one user exception from `~/.config/load-watch/gui-hog.toml`.
    func removeException(kind: ExceptionKind, value: String) -> VetResult {
        if cfg.demo {
            demoLock.lock()
            defer { demoLock.unlock() }
            let before = demoUserExceptions.count
            demoUserExceptions.removeAll { $0.kind == kind && $0.value.lowercased() == value.lowercased() }
            return demoUserExceptions.count < before ? VetResult(code: 0, reason: "") : VetResult(code: 1, reason: "not found in demo exceptions")
        }
        guard let res = gui(exceptionsRemoveArgv(kind: kind, value: value), timeout: 10) else { return VetResult(code: 1, reason: "could not run gui-hog") }
        var reason = ""
        if let d = res.out.data(using: .utf8), let o = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] {
            reason = sanitize(o["reason"] as? String ?? "", limit: 120)
        }
        return VetResult(code: res.status, reason: reason)
    }
}

/// Reads the live process for a row: pid, kernel start time, bundle id and launch date. Main thread only (NSRunningApplication).
func liveProc(for r: Row) -> (app: NSRunningApplication?, live: LiveProc?) {
    guard let app = NSRunningApplication(processIdentifier: pid_t(r.rootPid)), !app.isTerminated else { return (nil, nil) }
    return (app, LiveProc(pid: Int(app.processIdentifier), startEpoch: liveStartEpoch(Int(app.processIdentifier)), bundleId: app.bundleIdentifier,
                          launchEpoch: app.launchDate?.timeIntervalSince1970))
}

enum QuitKind { case polite, force }

/// Quit one row. Order (D4): vet (the Python core, live) -> identity re-check on this very pid -> terminate() / forceTerminate(). Call on the main
/// thread, after `vet` returned 0 (the caller runs vet off the main thread). `app` is set when the request was sent, so the caller can watch it exit.
func performQuit(_ r: Row, kind: QuitKind, demo: Bool) -> (ok: Bool, text: String, app: NSRunningApplication?) {
    if demo { return (true, "demo: nothing was touched", nil) }
    let (app, live) = liveProc(for: r)
    let id = identityMatches(r, live)
    guard id.ok, let target = app else { return (false, "refused: " + id.why, nil) }
    let sent = kind == .polite ? target.terminate() : target.forceTerminate()
    return sent ? (true, kind == .polite ? "quitting…" : "force quit sent", target) : (false, "the app did not accept the request", nil)
}
