// UI.swift: the window (E1-E4). Plain NSTextField.stringValue for every untrusted string (J3), NSStackView layout, no key equivalents anywhere on the
// main window, Return/Escape swallowed. Buttons: per row Quit and Force Quit… (a confirm sheet whose default is Cancel); bottom Wait (leftmost, the
// initial first responder, does nothing), Ignore 1 h, Quit All… (a confirm sheet, Cancel default). PR 3c adds Freeze N min and Freeze… (indefinite,
// a confirm sheet, Cancel default) on a row, and a Resume line per frozen app; none is ever pressed for you (B6: the sampler's auto-freeze list runs in Python, not here).
import AppKit
import Foundation
import UniformTypeIdentifiers

/// The window's frame (E6): closable (that is Wait), miniaturizable (it stays reachable from the Dock and acts on nothing), resizable vertically (width locked), and it floats above other windows.
let dialogStyleMask: NSWindow.StyleMask = [.titled, .closable, .miniaturizable, .resizable]
let dialogWindowLevel: NSWindow.Level = .floating

final class FlippedStackView: NSStackView {
    override var isFlipped: Bool { true }
}

final class GuardedWindow: NSWindow {
    override func performKeyEquivalent(with event: NSEvent) -> Bool {
        if event.type == .keyDown && swallowsKey(event.keyCode) { return true }
        return super.performKeyEquivalent(with: event)
    }
    override func keyDown(with event: NSEvent) {
        if swallowsKey(event.keyCode) { return }
        super.keyDown(with: event)
    }
    override func cancelOperation(_ sender: Any?) {}
}

final class Dialog: NSObject, NSApplicationDelegate, NSWindowDelegate {
    let cfg: Config
    let runner: Runner
    var window: GuardedWindow!
    var container = NSView()
    var topStack = NSStackView()
    var scrollView = NSScrollView()
    var bodyStack = FlippedStackView()
    var bottomStack = NSStackView()
    var scrollHeightConstraint: NSLayoutConstraint?
    var isProgrammaticResize = false
    var userResizedHeight: CGFloat?
    var waitButton: NSButton?
    var snap = Snapshot(t: 0, load: nil, ncpu: nil, cpu5m: nil, holds: [], rows: [], more: 0, protectedHidden: 0, rssTrigger: false)
    var rows: [Row] = []        // the rows on screen: first-seen order, never re-sorted (mergeRows)
    var grace = ClickGrace()    // per-control-group click grace (a row, a Frozen entry, the bottom bar): one row's change never delays another row's click
    var busyRows: Set<String> = []     // rows with an action in flight (queued, checking, freezing, excluding): their buttons are disabled, no other row's are
    var busyEntries: Set<String> = []  // Frozen entries being resumed
    var exceptionsList: ExceptionsList?
    var exceptionsSheet: ExceptionsController?
    let freezeQueue = DispatchQueue(label: "ade.gui-hog.freeze")   // freezes run one after another (each takes frozen.lock): rapid clicks on several rows queue, none is lost
    var renderSig = ""          // what the last rebuild drew: an identical rebuild is skipped (it would only destroy a button mid-click)
    var lastBytes = Data()
    var status: [String: String] = [:]
    var acted = false
    var frozenEntries: [FrozenEntry] = []
    var frozenRoots: Set<Int> = []
    var dialogTicks = 0
    var activity: NSObjectProtocol?   // keeps App Nap off while the window is open (a minimized window must keep refreshing and ticking the thaw clock)
    var frozenBusy = false
    var noHoldSince: Date?
    var timer: Timer?
    let autoCloseS = 120.0            // E4 (K4): close 2 min after the hold ends
    let rowHeight: CGFloat = 36       // every row is this tall, whatever it shows
    let statusWidth: CGFloat = 230    // the note or status label never changes the window width
    let rootWidth: CGFloat = 1270     // the window width is fixed (required constraint): a sheet never re-centres under the pointer
    let innerWidth: CGFloat = 1238    // rootWidth minus 16px left + 16px right inset
    let rowAreaWidth: CGFloat = 1218  // innerWidth minus vertical scrollbar gutter

    init(_ cfg: Config) { self.cfg = cfg; self.runner = Runner(cfg) }

    func installEditMenu() {
        // Minimal App + Edit menu so Cmd+C/V/X/A work in the Exceptions sheet text field; no Quit item (Cmd+Q never bypasses Wait).
        let mainMenu = NSMenu()
        let appMenuItem = NSMenuItem()
        appMenuItem.submenu = NSMenu(title: "ADE GUI Hog")
        mainMenu.addItem(appMenuItem)
        let editMenuItem = NSMenuItem()
        let editMenu = NSMenu(title: "Edit")
        editMenu.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu
        mainMenu.addItem(editMenuItem)
        NSApp.mainMenu = mainMenu
    }

    func applicationDidFinishLaunching(_ n: Notification) {
        installEditMenu()
        activity = ProcessInfo.processInfo.beginActivity(options: [.userInitiatedAllowingIdleSystemSleep], reason: "ADE GUI Hog dialog is open: refresh and thaw clock")
        window = GuardedWindow(contentRect: NSRect(x: 0, y: 0, width: rootWidth, height: 400), styleMask: dialogStyleMask, backing: .buffered, defer: false)
        window.title = cfg.demo ? "ADE GUI Hog (demo)" : "A build is waiting: desktop apps are busy"
        window.level = dialogWindowLevel
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.contentMinSize = NSSize(width: rootWidth, height: 320)
        window.contentMaxSize = NSSize(width: rootWidth, height: 10_000)

        for st in [topStack, bodyStack, bottomStack] as [NSStackView] {
            st.orientation = .vertical
            st.alignment = .leading
            st.spacing = 8
            st.translatesAutoresizingMaskIntoConstraints = false
        }
        scrollView.translatesAutoresizingMaskIntoConstraints = false
        scrollView.hasVerticalScroller = true
        scrollView.hasHorizontalScroller = false
        scrollView.borderType = .noBorder
        scrollView.drawsBackground = false
        scrollView.scrollerStyle = .legacy
        scrollView.autohidesScrollers = true
        scrollView.documentView = bodyStack
        scrollView.contentView.postsBoundsChangedNotifications = true
        NotificationCenter.default.addObserver(self, selector: #selector(scrollBoundsChanged(_:)), name: NSView.boundsDidChangeNotification, object: scrollView.contentView)

        container.autoresizingMask = [.width, .height]
        container.addSubview(topStack)
        container.addSubview(scrollView)
        container.addSubview(bottomStack)
        window.contentView = container

        let sh = scrollView.heightAnchor.constraint(equalToConstant: 200)
        sh.priority = .defaultHigh
        scrollHeightConstraint = sh

        NSLayoutConstraint.activate([
            topStack.topAnchor.constraint(equalTo: container.topAnchor, constant: 16),
            topStack.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 16),
            topStack.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -16),
            scrollView.topAnchor.constraint(equalTo: topStack.bottomAnchor, constant: 8),
            scrollView.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 16),
            scrollView.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -16),
            sh,
            bodyStack.topAnchor.constraint(equalTo: scrollView.contentView.topAnchor),
            bodyStack.leadingAnchor.constraint(equalTo: scrollView.contentView.leadingAnchor),
            bodyStack.widthAnchor.constraint(equalToConstant: rowAreaWidth),
            bottomStack.topAnchor.constraint(equalTo: scrollView.bottomAnchor, constant: 8),
            bottomStack.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 16),
            bottomStack.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -16),
            bottomStack.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -16),
        ])

        refresh(force: true)
        window.center()
        // A window the sampler opens must not take the keyboard from whatever the operator is typing into (adversary round 1, finding 2):
        // it is shown at the floating level without activating the app. A click on it activates it. The operator's own `show`/`demo` activates.
        if cfg.manual || cfg.demo {
            window.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            if let w = waitButton { window.makeFirstResponder(w) }
        } else {
            window.orderFrontRegardless()
        }
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            guard let self = self else { return }
            self.dialogTicks += 1
            if thawDueTick(self.dialogTicks) { DispatchQueue.global().async { self.runner.thawDue(by: "dialog"); DispatchQueue.main.async { self.pollFrozen() } } }   // F5: the window's own clock
            self.refresh(force: false)
        }
        DispatchQueue.global().async { self.runner.thawDue(by: "dialog"); DispatchQueue.main.async { self.pollFrozen() } }   // F5b
        refreshExceptions()
    }

    func windowDidResize(_ notification: Notification) {
        if !isProgrammaticResize, let w = window {
            userResizedHeight = w.contentLayoutRect.height
            let bodyH = Double(bodyStack.fittingSize.height)
            let viewH = Double(scrollView.contentView.bounds.height)
            scrollView.autohidesScrollers = !(bodyH > viewH + 0.5)
            let now = Date().timeIntervalSince1970
            updateScrollClickGrace(now: now)
            let bottomY = Int(w.frame.minY.rounded())
            let liveTargetsEmpty = quitAllTargets(rows).filter { !isRowExcluded($0) }.isEmpty
            grace.note("bottom", sig: "\(bottomY)|\(liveTargetsEmpty)", now: now)
        }
    }

    @objc func scrollBoundsChanged(_ notification: Notification) {
        if !isProgrammaticResize {
            updateScrollClickGrace(now: Date().timeIntervalSince1970)
        }
    }

    func updateScrollClickGrace(now: Double) {
        let topY = window.map { Int($0.frame.maxY.rounded()) } ?? 0
        let scrollY = Int(scrollView.contentView.bounds.origin.y.rounded())
        for (i, r) in rows.enumerated() {
            grace.note("row:" + r.appId, sig: rowScreenLayoutSig(r, index: i, snap, excluded: isRowExcluded(r), topY: topY, scrollY: scrollY), now: now)
        }
        for (i, e) in frozenEntries.enumerated() {
            grace.note("entry:" + e.id, sig: "\(i)|\(rows.count)|\(topY)|\(scrollY)", now: now)
        }
    }

    func refreshExceptions() {
        DispatchQueue.global().async {
            let list = self.runner.listExceptions()
            DispatchQueue.main.async {
                if let list = list, list != self.exceptionsList {
                    self.exceptionsList = list
                    self.rebuild()
                }
            }
        }
    }

    func isRowExcluded(_ r: Row) -> Bool {
        guard let list = exceptionsList else { return false }
        return rowMatchesExceptionItems(r, list.user) || rowMatchesExceptionItems(r, list.shipped)
    }

    /// Ask the Python core what is frozen (off the main thread), and redraw when it changed. Never overlaps itself.
    func pollFrozen() {
        if frozenBusy { return }
        frozenBusy = true
        DispatchQueue.global().async {
            let res = self.runner.frozen()
            DispatchQueue.main.async {
                self.frozenBusy = false
                guard let r = res else { return }
                if r.entries != self.frozenEntries || r.roots != self.frozenRoots { self.frozenEntries = r.entries; self.frozenRoots = r.roots; self.rows = markFrozen(self.rows, rootPids: r.roots); self.status = clearStaleFrozen(self.status, rows: self.rows); self.rebuild() }
            }
        }
    }

    // The red close button is Wait: it leaves with no action of its own.
    func windowShouldClose(_ sender: NSWindow) -> Bool { finish(0); return false }

    // MARK: snapshot refresh (D3, E4)

    func refresh(force: Bool) {
        let url = URL(fileURLWithPath: cfg.stateDir).appendingPathComponent("gui-hog/snapshot.json")
        if let h = try? FileHandle(forReadingFrom: url) {
            let data = (try? h.read(upToCount: 1_000_000)) ?? Data()
            try? h.close()
            if (force || data != lastBytes), let s = parseSnapshot(data) { snap = s; rows = mergeRows(old: rows, new: s.rows); rows = markFrozen(rows, rootPids: frozenRoots); lastBytes = data; rebuild() }
        }
        pollFrozen()
        // The title bar must agree with the body: it was set once at launch to "A build is waiting" and never
        // updated, so after the last hold cleared the title still said a build was waiting while the body said
        // "No build is waiting now." (operator, 2026-11-21).
        window.title = cfg.demo ? "ADE GUI Hog (demo)" : (snap.holds.isEmpty
            ? (cfg.manual ? "Opened by hand: no build is waiting." : "No build is waiting now.")
            : "A build is waiting: desktop apps are busy")
        if snap.holds.isEmpty && !cfg.manual && !cfg.demo {
            if noHoldSince == nil { noHoldSince = Date(); rebuild() }
            if let t = noHoldSince, Date().timeIntervalSince(t) >= autoCloseS { finish(0) }
        } else if noHoldSince != nil { noHoldSince = nil; rebuild() }
    }

    // MARK: layout (E1-E3)

    func label(_ text: String, size: CGFloat = 13, weight: NSFont.Weight = .regular, color: NSColor = .labelColor, width: CGFloat? = nil, align: NSTextAlignment = .left) -> NSTextField {
        let l = NSTextField(labelWithString: text)   // plain stringValue: never attributed or HTML (J3)
        l.font = .systemFont(ofSize: size, weight: weight)
        l.textColor = color
        l.alignment = align
        l.lineBreakMode = .byTruncatingTail
        l.maximumNumberOfLines = 1
        if let w = width { l.widthAnchor.constraint(equalToConstant: w).isActive = true }
        return l
    }

    func button(_ title: String, tag: Int, action: Selector, enabled: Bool = true) -> NSButton {
        let b = NSButton(title: title, target: self, action: action)
        b.tag = tag
        b.keyEquivalent = ""
        b.isEnabled = enabled
        b.refusesFirstResponder = true   // only Wait takes focus (buttonRefusesFocus): Tab then Space can press nothing else
        return b
    }

    func allowed(_ key: String) -> Bool { grace.allowed(key, now: Date().timeIntervalSince1970) }

    func rebuild() {
        let excSig = exceptionsList.map { "\($0.user.count)|\($0.user.map { "\($0.kind.rawValue):\($0.value)" }.joined(separator: ","))|\($0.shipped.count)" } ?? ""
        let sig = "\(snap)|\(rows)|\(status.sorted(by: { $0.key < $1.key }))|\(frozenEntries)|\(noHoldSince != nil)|\(busyRows.sorted())|\(busyEntries.sorted())|\(excSig)"
        if sig == renderSig { return }
        renderSig = sig
        let now = Date().timeIntervalSince1970
        let savedScrollY = Double(scrollView.contentView.bounds.origin.y)

        for st in [topStack, bodyStack, bottomStack] as [NSStackView] {
            for v in st.arrangedSubviews { st.removeArrangedSubview(v); v.removeFromSuperview() }
        }

        // Fixed header above the scroll view: one fixed header line + column headers, never scrolled away.
        topStack.addArrangedSubview(label(headerLine(snap), size: 14, weight: .semibold, width: innerWidth))
        topStack.addArrangedSubview(NSBox.separator(width: innerWidth))
        let head = NSStackView(views: [label("App", size: 11, color: .secondaryLabelColor, width: 250), label("cores (5 min)", size: 11, color: .secondaryLabelColor, width: 85, align: .right),
                                       label("CPU now", size: 11, color: .secondaryLabelColor, width: 70, align: .right), label("RAM", size: 11, color: .secondaryLabelColor, width: 70, align: .right)])
        head.spacing = 10
        topStack.addArrangedSubview(head)

        // Scrollable middle: app rows, frozen apps, CPU load sources, and footer counts.
        var rowExcludedFlags: [Bool] = []
        for (i, r) in rows.enumerated() {
            let excluded = isRowExcluded(r)
            rowExcludedFlags.append(excluded)
            let note = excluded ? "excluded (saved to gui-hog.toml)" : rowNote(r)
            let busy = busyRows.contains(r.appId)
            let dim: NSColor = note == nil ? .labelColor : .tertiaryLabelColor
            let nameBox = NSStackView(views: [label(r.name, weight: .medium, color: dim), label(r.bundleId.isEmpty ? "no bundle id" : r.bundleId, size: 10, color: .secondaryLabelColor)])
            nameBox.orientation = .vertical
            nameBox.alignment = .leading
            nameBox.spacing = 0
            nameBox.widthAnchor.constraint(equalToConstant: 250).isActive = true
            var views: [NSView] = [nameBox, label(fmtCores(r.cores5m), color: dim, width: 85, align: .right), label(fmtCPU(r.cpuNow), color: dim, width: 70, align: .right),
                                   label(fmtRAM(r.rssMb), color: dim, width: 70, align: .right)]
            if let n = note {
                views.append(label(n, size: 11, color: .secondaryLabelColor, width: statusWidth))
                if !excluded && r.present && r.hostsBuild && (rowExceptionTarget(r) != nil || r.rootPid > 1) {
                    views.append(button("Exclude", tag: i, action: #selector(excludePressed(_:)), enabled: !busy))
                }
            } else {
                views.append(button("Quit", tag: i, action: #selector(quitPressed(_:)), enabled: !busy))
                views.append(button("Force Quit…", tag: i, action: #selector(forcePressed(_:)), enabled: !busy))
                if rowFreezeAllowed(r, snap) {
                    views.append(button("Freeze \(snap.freezeMinutes) min", tag: i, action: #selector(freezePressed(_:)), enabled: !busy))
                    views.append(button("Freeze…", tag: i, action: #selector(freezeIndefinitePressed(_:)), enabled: !busy))
                }
                if rowExceptionTarget(r) != nil || (r.present && r.rootPid > 1) {
                    views.append(button("Exclude", tag: i, action: #selector(excludePressed(_:)), enabled: !busy))
                }
                views.append(label(status[r.appId] ?? "", size: 11, color: .secondaryLabelColor, width: statusWidth))
            }
            let line = NSStackView(views: views)
            line.spacing = 10
            line.alignment = .centerY
            line.heightAnchor.constraint(equalToConstant: rowHeight).isActive = true
            line.clipsToBounds = true   // an app-controlled name in a tall-fonted script can never draw over, or push, a neighbouring row
            line.setClippingResistancePriority(.defaultLow, for: .vertical)
            bodyStack.addArrangedSubview(line)
        }
        if !frozenEntries.isEmpty {
            bodyStack.addArrangedSubview(NSBox.separator(width: rowAreaWidth))
            bodyStack.addArrangedSubview(label("Frozen (stopped, not quit): Resume undoes it", size: 11, color: .secondaryLabelColor))
            for (i, e) in frozenEntries.enumerated() {
                let line = NSStackView(views: [label(e.name, weight: .medium, width: 250), label(e.alive ? thawText(e, now: Int(now)) : "root is gone", size: 11, color: .secondaryLabelColor, width: 200),
                                               button("Resume", tag: i, action: #selector(resumePressed(_:)), enabled: !busyEntries.contains(e.id))])
                if let k = frozenKeptText(e) { line.addArrangedSubview(label(k, size: 11, color: .secondaryLabelColor)) }
                if let s = status["entry:" + e.id] { line.addArrangedSubview(label(s, size: 11, color: .secondaryLabelColor)) }
                line.spacing = 10
                line.alignment = .centerY
                bodyStack.addArrangedSubview(line)
            }
        }
        if !snap.sources.isEmpty {   // Q2: what really uses the cores. Text rows only: this block builds no control, so nothing here can be frozen, quit or stopped
            bodyStack.addArrangedSubview(NSBox.separator(width: rowAreaWidth))
            bodyStack.addArrangedSubview(label("What is using the CPU now (shown only; Freeze is offered on the app rows above)", size: 11, color: .secondaryLabelColor, width: rowAreaWidth))
            for src in snap.sources.prefix(8) { bodyStack.addArrangedSubview(label(sourceLine(src), size: 11, width: rowAreaWidth)) }
            if snap.sources.count > 8 || snap.sourcesMore > 0 { bodyStack.addArrangedSubview(label("+\(max(0, snap.sources.count - 8) + snap.sourcesMore) more sources", size: 11, color: .secondaryLabelColor, width: rowAreaWidth)) }
        }
        var foot: [String] = []
        if snap.more > 0 { foot.append("+\(snap.more) more") }
        if snap.protectedHidden > 0 { foot.append("\(snap.protectedHidden) protected apps hidden") }
        if !foot.isEmpty { bodyStack.addArrangedSubview(label(foot.joined(separator: " · "), size: 11, color: .secondaryLabelColor, width: rowAreaWidth)) }

        // Fixed footer below the scroll view: holds + action bar stay pinned on screen and never clip behind the Dock.
        bottomStack.addArrangedSubview(NSBox.separator(width: innerWidth))
        if cfg.demo {
            bottomStack.addArrangedSubview(label("DEMO: these apps are made up; no button touches anything.", color: .systemOrange, width: innerWidth))
        } else if snap.holds.isEmpty {
            bottomStack.addArrangedSubview(label(cfg.manual ? "Opened by hand: no build is waiting." : "No build is waiting now.", color: .secondaryLabelColor, width: innerWidth))
        }
        for h in snap.holds { bottomStack.addArrangedSubview(label(holdLine(h), color: .secondaryLabelColor, width: innerWidth)) }
        let liveTargets = quitAllTargets(rows).filter { !isRowExcluded($0) }
        var bottom: [NSView] = []
        for (i, spec) in bottomButtons.enumerated() {
            let b = button(spec.title, tag: i, action: #selector(bottomPressed(_:)), enabled: !(spec.action == .quitAll && liveTargets.isEmpty))
            b.keyEquivalent = spec.keyEquivalent
            b.refusesFirstResponder = buttonRefusesFocus(spec.action)
            if spec.action == .wait { waitButton = b }
            bottom.append(b)
        }
        let bar = NSStackView(views: bottom)
        bar.spacing = 12
        bottomStack.addArrangedSubview(bar)

        topStack.layoutSubtreeIfNeeded()
        bodyStack.layoutSubtreeIfNeeded()
        bottomStack.layoutSubtreeIfNeeded()

        let fixedHeight = Double(16 + topStack.fittingSize.height + 8 + 8 + bottomStack.fittingSize.height + 16)
        let bodyHeight = Double(bodyStack.fittingSize.height)
        var finalScrollY = 0
        if let w = window {
            let visible = (w.screen ?? NSScreen.main)?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
            let titlebarH = max(0, Double(w.frame.height - w.contentLayoutRect.height))
            let maxContentH = max(320.0, floor(Double(visible.height) * 0.85) - titlebarH)
            let autoLayout = computeScrollLayout(fixedHeight: fixedHeight, bodyHeight: bodyHeight, maxWindowHeight: maxContentH)
            let targetScrollH: Double
            let targetTotalH: Double
            let needsScroll: Bool
            if let userH = userResizedHeight {
                targetTotalH = min(max(320.0, Double(userH)), maxContentH)
                targetScrollH = max(120.0, targetTotalH - fixedHeight)
                needsScroll = bodyHeight > targetScrollH + 0.5
            } else {
                targetScrollH = autoLayout.scrollHeight
                targetTotalH = autoLayout.totalHeight
                needsScroll = autoLayout.needsScroll
            }
            scrollView.autohidesScrollers = !needsScroll
            scrollHeightConstraint?.constant = CGFloat(targetScrollH)
            isProgrammaticResize = true
            let topLeft = NSPoint(x: w.frame.minX, y: w.frame.maxY)
            if w.isVisible {
                let frameH = targetTotalH + titlebarH
                let originY = clampedWindowOriginY(topY: Double(topLeft.y), windowHeight: frameH, visibleMinY: Double(visible.minY), visibleMaxY: Double(visible.maxY))
                w.setFrame(NSRect(x: w.frame.minX, y: CGFloat(originY), width: w.frame.width, height: CGFloat(frameH)), display: true)
            } else {
                w.setContentSize(NSSize(width: rootWidth, height: CGFloat(targetTotalH)))
            }
            isProgrammaticResize = false
            w.layoutIfNeeded()
            let clampedY = clampScrollOriginY(savedScrollY, contentHeight: bodyHeight, viewportHeight: Double(scrollView.contentView.bounds.height))
            finalScrollY = Int(clampedY.rounded())
            isProgrammaticResize = true
            scrollView.contentView.scroll(to: NSPoint(x: 0, y: CGFloat(clampedY)))
            scrollView.reflectScrolledClipView(scrollView.contentView)
            isProgrammaticResize = false
        }
        if let w = waitButton, window?.isKeyWindow == true { window?.makeFirstResponder(w) }
        // Record ClickGrace AFTER frame clamping and scroll restoration so any upward frame clamp or scroll shift restarts grace.
        let topY = window.map { Int($0.frame.maxY.rounded()) } ?? 0
        let bottomY = window.map { Int($0.frame.minY.rounded()) } ?? 0
        for (i, r) in rows.enumerated() {
            grace.note("row:" + r.appId, sig: rowScreenLayoutSig(r, index: i, snap, excluded: rowExcludedFlags[i], topY: topY, scrollY: finalScrollY), now: now)
        }
        for (i, e) in frozenEntries.enumerated() {
            grace.note("entry:" + e.id, sig: "\(i)|\(rows.count)|\(topY)|\(finalScrollY)", now: now)
        }
        grace.note("bottom", sig: "\(bottomY)|\(liveTargets.isEmpty)", now: now)
        grace.keepOnly(Set(rows.map { "row:" + $0.appId } + frozenEntries.map { "entry:" + $0.id } + ["bottom"]))
    }

    // MARK: actions

    func finish(_ requested: Int32) {
        timer?.invalidate()
        var code = requested
        if code == 0 && acted { code = 4 }   // D5: closed after Quit All or row actions
        if !cfg.demo { _ = runner.gui(exitArgv(code), timeout: 5) }
        exit(code)
    }

    @objc func bottomPressed(_ sender: NSButton) {
        guard sender.tag >= 0 && sender.tag < bottomButtons.count else { return }
        if bottomButtons[sender.tag].action != .wait && !allowed("bottom") { return }
        for e in effects(for: bottomButtons[sender.tag].action) {
            switch e {
            case .close(let c): finish(c)
            case .run(let argv): if !cfg.demo { _ = runner.gui(argv, timeout: 10) }
            case .confirmQuitAll: confirmQuitAll()
            case .openExceptions: openExceptionsSheet()
            }
        }
    }

    func refusal(_ v: VetResult) -> String {
        switch v.code {
        case 3: return "protected or part of a build: no actions"
        case 4: return "refused: the app changed since this window was drawn"
        case 5: return "has a terminal or build inside: no actions"
        default: return "refused: could not check it" + (v.reason.isEmpty ? "" : " (\(v.reason))")
        }
    }

    /// vet (off the main thread) -> identity re-check and terminate (main thread). `done` runs on the main thread when this row is finished.
    func quit(_ r: Row, kind: QuitKind, done: @escaping () -> Void) {
        if busyRows.contains(r.appId) { done(); return }   // an action on this row is already in flight (a second click, or Quit All on a row being frozen)
        busyRows.insert(r.appId)
        status[r.appId] = "checking…"
        rebuild()
        DispatchQueue.global().async {
            let v = self.runner.vet(r)
            DispatchQueue.main.async {
                self.busyRows.remove(r.appId)
                if v.code != 0 { self.status[r.appId] = self.refusal(v) } else {
                    let res = performQuit(r, kind: kind, demo: self.cfg.demo)
                    self.status[r.appId] = res.text
                    if res.ok {
                        self.acted = true
                        self.runner.log(kind == .polite ? "quit" : "force-quit", r)
                        if kind == .polite, let app = res.app { self.watch(r, app) }
                    }
                }
                self.rebuild()
                done()
            }
        }
    }

    /// G1: terminate() can return before the app exits: watch isTerminated; after 30 s say it may be asking to save. No escalation.
    func watch(_ r: Row, _ app: NSRunningApplication) {
        var ticks = 0
        Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { t in
            ticks += 1
            if app.isTerminated { self.status[r.appId] = "quit"; t.invalidate(); self.rebuild() }
            else if ticks >= 30 { self.status[r.appId] = "still running (it may be asking to save)"; t.invalidate(); self.rebuild() }
        }
    }

    func freezeRefusal(_ v: VetResult) -> String {
        switch v.code {
        case 3: return "protected or part of a build: not frozen"
        case 4: return "refused: the app changed since this window was drawn"
        case 5: return "not frozen: " + (v.reason.isEmpty ? "it has a terminal, a build or a second instance inside" : v.reason)
        case 6: return "Freeze is off or the app is gone" + (v.reason.isEmpty ? "" : " (\(v.reason))")
        case 8: return "refused: the load sampler is not running, so nothing would resume it"
        case 10: return "no answer in time: check the Frozen list"
        default: return "refused: could not freeze it" + (v.reason.isEmpty ? "" : " (\(v.reason))")
        }
    }

    /// Freeze (off the main thread; the Python core vets everything live). `minutes` nil is indefinite. Only a button press gets here (B6: the sampler's auto-freeze list runs in Python, not through this window).
    /// Every click is kept: the freezes of several rows run one after another on `freezeQueue` (each holds frozen.lock for its whole run, so two at once would
    /// time out the second), the row shows "queued…" until its turn, and only THIS row's buttons are disabled meanwhile.
    func freeze(_ r: Row, minutes: Int?) {
        if busyRows.contains(r.appId) { return }
        busyRows.insert(r.appId)
        status[r.appId] = "queued…"
        rebuild()
        freezeQueue.async {
            DispatchQueue.main.async { self.status[r.appId] = "freezing…"; self.rebuild() }
            let v = self.runner.freeze(r, minutes: minutes)
            DispatchQueue.main.async {
                self.busyRows.remove(r.appId)
                if v.code == 0 { self.status[r.appId] = "frozen"; self.acted = true; self.frozenRoots.insert(r.rootPid); self.rows = markFrozen(self.rows, rootPids: self.frozenRoots) } else { self.status[r.appId] = self.freezeRefusal(v) }
                self.rebuild()
                self.pollFrozen()
            }
        }
    }

    @objc func freezePressed(_ sender: NSButton) {
        guard sender.tag >= 0 && sender.tag < rows.count, allowed("row:" + rows[sender.tag].appId) else { return }
        let r = rows[sender.tag]
        guard rowFreezeAllowed(r, snap) else { return }
        freeze(r, minutes: snap.freezeMinutes)
    }

    @objc func freezeIndefinitePressed(_ sender: NSButton) {
        guard sender.tag >= 0 && sender.tag < rows.count, allowed("row:" + rows[sender.tag].appId) else { return }
        let r = rows[sender.tag]
        guard rowFreezeAllowed(r, snap) else { return }
        let a = NSAlert()
        a.alertStyle = .warning
        a.messageText = "Freeze \(r.name) with no timer?"
        a.informativeText = "\(r.name) stops completely and does not wake up until you press Resume (here or in the menu bar). Its windows stop responding. Nothing is lost."
        a.addButton(withTitle: "Cancel")          // the default
        a.addButton(withTitle: "Freeze")
        a.beginSheetModal(for: window) { resp in
            if resp == .alertSecondButtonReturn { self.freeze(r, minutes: nil) }
        }
    }

    @objc func resumePressed(_ sender: NSButton) {
        guard sender.tag >= 0 && sender.tag < frozenEntries.count, allowed("entry:" + frozenEntries[sender.tag].id) else { return }
        let e = frozenEntries[sender.tag]
        if busyEntries.contains(e.id) { return }
        busyEntries.insert(e.id)
        status["entry:" + e.id] = "resuming…"
        rebuild()
        DispatchQueue.global().async {
            let ok = self.runner.resume(e.id, by: "dialog")
            DispatchQueue.main.async {
                self.busyEntries.remove(e.id)
                self.status["entry:" + e.id] = ok ? "resumed" : "could not resume it: run `gui-hog thaw --all`"
                self.rebuild()
                self.pollFrozen()
            }
        }
    }

    @objc func quitPressed(_ sender: NSButton) {
        guard sender.tag >= 0 && sender.tag < rows.count, allowed("row:" + rows[sender.tag].appId) else { return }
        let r = rows[sender.tag]
        guard rowActionsAllowed(r) else { return }
        quit(r, kind: .polite) {}
    }

    @objc func forcePressed(_ sender: NSButton) {
        guard sender.tag >= 0 && sender.tag < rows.count, allowed("row:" + rows[sender.tag].appId) else { return }
        let r = rows[sender.tag]
        guard rowActionsAllowed(r) else { return }
        let a = NSAlert()
        a.alertStyle = .warning
        a.messageText = "Force Quit \(r.name)?"
        a.informativeText = "Any unsaved work in \(r.name) is lost. This is the same as Force Quit in Activity Monitor."
        a.addButton(withTitle: "Cancel")          // first button = the default (Return); Escape also means Cancel
        a.addButton(withTitle: "Force Quit")
        a.buttons[1].hasDestructiveAction = true
        a.buttons[1].refusesFirstResponder = true   // Tab then Space cannot reach Force Quit
        a.window.initialFirstResponder = a.buttons[0]
        a.beginSheetModal(for: window) { resp in
            if resp == .alertSecondButtonReturn { self.quit(r, kind: .force) {} }
        }
    }

    @objc func excludePressed(_ sender: NSButton) {
        guard sender.tag >= 0 && sender.tag < rows.count, allowed("row:" + rows[sender.tag].appId) else { return }
        let r = rows[sender.tag]
        guard !busyRows.contains(r.appId) else { return }
        // Resolve the full non-truncated identity from the live process when available (snapshot strings clip at 80/200 chars).
        var liveBid: String? = nil
        var liveBp: String? = nil
        if !cfg.demo, let want = r.rootStartEpoch, let have = liveStartEpoch(r.rootPid), abs(want - have) <= 1,
           let app = NSRunningApplication(processIdentifier: pid_t(r.rootPid)), !app.isTerminated {
            liveBid = app.bundleIdentifier
            liveBp = app.bundleURL?.path
        }
        guard let target = resolvedExceptionTarget(r, liveBundleId: liveBid, liveBundlePath: liveBp) else {
            status[r.appId] = "could not resolve full app identity; use Exceptions…"
            rebuild()
            return
        }
        busyRows.insert(r.appId)
        status[r.appId] = "excluding…"
        rebuild()
        DispatchQueue.global().async {
            let res = self.runner.addException(kind: target.kind, value: target.value)
            let updated = self.runner.listExceptions()
            DispatchQueue.main.async {
                self.busyRows.remove(r.appId)
                if let updated = updated { self.exceptionsList = updated }
                self.status[r.appId] = res.code == 0 ? "excluded (saved)" : ("could not exclude" + (res.reason.isEmpty ? "" : ": \(res.reason)"))
                self.rebuild()
            }
        }
    }

    func openExceptionsSheet() {
        guard exceptionsSheet == nil else { return }
        let ctrl = ExceptionsController(runner: runner, parentWindow: window) { [weak self] updated in
            guard let self = self else { return }
            if let updated = updated { self.exceptionsList = updated }
            self.rebuild()
        } onClose: { [weak self] in
            self?.exceptionsSheet = nil
        }
        exceptionsSheet = ctrl
        ctrl.present()
    }

    func confirmQuitAll() {
        let targets = quitAllTargets(rows).filter { !isRowExcluded($0) }
        guard !targets.isEmpty else { return }
        let a = NSAlert()
        a.alertStyle = .warning
        a.messageText = "Quit \(targets.count) app\(targets.count == 1 ? "" : "s")?"
        a.informativeText = targets.map { "• " + $0.name }.joined(separator: "\n") + "\n\nEach app is asked to quit normally and may show its own save sheet. Nothing is force quit."
        a.addButton(withTitle: "Cancel")          // the default
        a.addButton(withTitle: "Quit \(targets.count)")
        a.buttons[1].refusesFirstResponder = true
        a.window.initialFirstResponder = a.buttons[0]
        a.beginSheetModal(for: window) { resp in
            guard resp == .alertSecondButtonReturn else { return }
            var rest = targets
            func next() { if rest.isEmpty { return }; let r = rest.removeFirst(); self.quit(r, kind: .polite) { next() } }
            next()
        }
    }
}

final class ExceptionsController: NSObject {
    let runner: Runner
    weak var parentWindow: NSWindow?
    let onChange: (ExceptionsList?) -> Void
    let onClose: () -> Void
    var sheet: NSWindow!
    var kindPopup = NSPopUpButton()
    var inputField = NSTextField()
    var statusLabel = NSTextField(labelWithString: "")
    var userHeader = NSTextField(labelWithString: "")
    var userScroll = NSScrollView()
    var userStack = FlippedStackView()
    var shippedScroll = NSScrollView()
    var shippedStack = FlippedStackView()
    var currentList: ExceptionsList?
    var busy = false
    var listGeneration = 0
    let sheetWidth: CGFloat = 700
    let sheetHeight: CGFloat = 540
    let innerW: CGFloat = 668
    let scrollInnerW: CGFloat = 648

    init(runner: Runner, parentWindow: NSWindow, onChange: @escaping (ExceptionsList?) -> Void, onClose: @escaping () -> Void) {
        self.runner = runner
        self.parentWindow = parentWindow
        self.onChange = onChange
        self.onClose = onClose
    }

    private func makeLabel(_ text: String, size: CGFloat = 12, weight: NSFont.Weight = .regular, color: NSColor = .labelColor, width: CGFloat? = nil) -> NSTextField {
        let l = NSTextField(labelWithString: text)
        l.font = .systemFont(ofSize: size, weight: weight)
        l.textColor = color
        l.lineBreakMode = .byTruncatingTail
        l.maximumNumberOfLines = 1
        if let w = width { l.widthAnchor.constraint(equalToConstant: w).isActive = true }
        return l
    }

    private func makeScrollBox(_ scroll: NSScrollView, stack: FlippedStackView, height: CGFloat) {
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 6
        stack.edgeInsets = NSEdgeInsets(top: 6, left: 8, bottom: 6, right: 8)
        stack.translatesAutoresizingMaskIntoConstraints = false
        scroll.translatesAutoresizingMaskIntoConstraints = false
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = false
        scroll.scrollerStyle = .legacy
        scroll.autohidesScrollers = false
        scroll.borderType = .bezelBorder
        scroll.drawsBackground = true
        scroll.documentView = stack
        NSLayoutConstraint.activate([
            scroll.widthAnchor.constraint(equalToConstant: innerW),
            scroll.heightAnchor.constraint(equalToConstant: height),
            stack.topAnchor.constraint(equalTo: scroll.contentView.topAnchor),
            stack.leadingAnchor.constraint(equalTo: scroll.contentView.leadingAnchor),
            stack.widthAnchor.constraint(equalToConstant: scrollInnerW),
        ])
    }

    func present() {
        sheet = NSWindow(contentRect: NSRect(x: 0, y: 0, width: sheetWidth, height: sheetHeight), styleMask: [.titled], backing: .buffered, defer: false)
        sheet.title = "App Exceptions"
        sheet.isReleasedWhenClosed = false

        let root = NSStackView()
        root.orientation = .vertical
        root.alignment = .leading
        root.spacing = 10
        root.edgeInsets = NSEdgeInsets(top: 16, left: 16, bottom: 16, right: 16)

        root.addArrangedSubview(makeLabel("App Exceptions", size: 15, weight: .semibold, width: innerW))
        root.addArrangedSubview(makeLabel("Excluded apps are never listed, quit, or frozen. User exceptions are stored in ~/.config/load-watch/gui-hog.toml.", size: 11, color: .secondaryLabelColor, width: innerW))

        for k in ExceptionKind.allCases { kindPopup.addItem(withTitle: k.label) }
        kindPopup.widthAnchor.constraint(equalToConstant: 140).isActive = true
        inputField.placeholderString = "com.example.App or /Applications/Example.app"
        inputField.widthAnchor.constraint(equalToConstant: 330).isActive = true
        inputField.target = self
        inputField.action = #selector(addPressed(_:))
        let pickBtn = NSButton(title: "Choose App…", target: self, action: #selector(chooseAppPressed(_:)))
        let addBtn = NSButton(title: "Add", target: self, action: #selector(addPressed(_:)))
        let addRow = NSStackView(views: [kindPopup, inputField, pickBtn, addBtn])
        addRow.spacing = 8
        addRow.alignment = .centerY
        root.addArrangedSubview(addRow)

        userHeader = makeLabel("User exceptions", size: 12, weight: .medium, width: innerW)
        root.addArrangedSubview(userHeader)
        makeScrollBox(userScroll, stack: userStack, height: 170)
        root.addArrangedSubview(userScroll)

        root.addArrangedSubview(makeLabel("Built-in exceptions (config/gui-hog.toml — read-only here)", size: 12, weight: .medium, width: innerW))
        makeScrollBox(shippedScroll, stack: shippedStack, height: 140)
        root.addArrangedSubview(shippedScroll)

        root.addArrangedSubview(makeLabel("Hard floor (always protected): Dock, Finder, WindowServer, loginwindow, Control Center, /System, /usr.", size: 11, color: .secondaryLabelColor, width: innerW))

        statusLabel = makeLabel("", size: 11, color: .secondaryLabelColor, width: innerW - 90)
        let doneBtn = NSButton(title: "Done", target: self, action: #selector(donePressed(_:)))
        let foot = NSStackView(views: [statusLabel, doneBtn])
        foot.spacing = 10
        foot.alignment = .centerY
        root.addArrangedSubview(foot)

        sheet.contentView = root
        NSLayoutConstraint.activate([root.widthAnchor.constraint(equalToConstant: sheetWidth)])
        sheet.layoutIfNeeded()
        sheet.setContentSize(root.fittingSize)

        reload()
        parentWindow?.beginSheet(sheet) { _ in self.onClose() }
    }

    func reload() {
        listGeneration += 1
        let gen = listGeneration
        statusLabel.stringValue = "Loading…"
        DispatchQueue.global().async {
            let list = self.runner.listExceptions()
            DispatchQueue.main.async {
                guard gen == self.listGeneration else { return }
                self.currentList = list
                self.render()
                self.onChange(list)
                if list == nil {
                    self.statusLabel.stringValue = "Could not load exceptions."
                } else if self.statusLabel.stringValue == "Loading…" {
                    self.statusLabel.stringValue = ""
                }
            }
        }
    }

    func render() {
        for v in userStack.arrangedSubviews { userStack.removeArrangedSubview(v); v.removeFromSuperview() }
        for v in shippedStack.arrangedSubviews { shippedStack.removeArrangedSubview(v); v.removeFromSuperview() }
        guard let list = currentList else {
            userStack.addArrangedSubview(makeLabel("Could not load exceptions list.", color: .systemRed, width: scrollInnerW - 16))
            return
        }
        userHeader.stringValue = "User exceptions (\(list.localPath))"
        if let err = list.localError, !err.isEmpty {
            userStack.addArrangedSubview(makeLabel("Config error: \(err)", size: 11, color: .systemRed, width: scrollInnerW - 16))
        }
        if list.user.isEmpty {
            userStack.addArrangedSubview(makeLabel("No user exceptions yet. Click Exclude on an app row or add one above.", size: 11, color: .secondaryLabelColor, width: scrollInnerW - 16))
        } else {
            for (i, item) in list.user.enumerated() {
                let rm = NSButton(title: "Remove", target: self, action: #selector(removePressed(_:)))
                rm.tag = i
                rm.isEnabled = !busy
                let row = NSStackView(views: [makeLabel(item.kind.label, size: 11, color: .secondaryLabelColor, width: 115),
                                              makeLabel(item.value, size: 12, width: scrollInnerW - 220),
                                              rm])
                row.spacing = 8
                row.alignment = .centerY
                userStack.addArrangedSubview(row)
            }
        }
        for item in list.shipped {
            let row = NSStackView(views: [makeLabel(item.kind.label, size: 11, color: .secondaryLabelColor, width: 115),
                                          makeLabel(item.value, size: 12, color: .secondaryLabelColor, width: scrollInnerW - 140)])
            row.spacing = 8
            row.alignment = .centerY
            shippedStack.addArrangedSubview(row)
        }
    }

    @objc func chooseAppPressed(_ sender: NSButton) {
        let panel = NSOpenPanel()
        panel.title = "Choose an application to exclude"
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.treatsFilePackagesAsDirectories = false
        panel.allowedContentTypes = [.applicationBundle]
        panel.beginSheetModal(for: sheet) { resp in
            guard resp == .OK, let url = panel.url else { return }
            let cleanName = sanitize(url.lastPathComponent, limit: 80)
            if let rawBid = Bundle(url: url)?.bundleIdentifier {
                let trimmedBid = rawBid.trimmingCharacters(in: .whitespacesAndNewlines)
                let cleanBid = sanitize(trimmedBid, limit: 200)
                if !trimmedBid.isEmpty && cleanBid == trimmedBid {
                    self.kindPopup.selectItem(at: ExceptionKind.allCases.firstIndex(of: .bundleId) ?? 0)
                    self.inputField.stringValue = cleanBid
                    self.statusLabel.stringValue = "Picked \(cleanName) (\(cleanBid)). Click Add to save."
                    return
                }
            }
            let rawPath = url.path
            let cleanPath = sanitize(rawPath, limit: 512)
            if cleanPath != rawPath {
                self.statusLabel.stringValue = "Selected app path contains disallowed invisible characters and cannot be saved."
                return
            }
            self.kindPopup.selectItem(at: ExceptionKind.allCases.firstIndex(of: .bundlePath) ?? 2)
            self.inputField.stringValue = cleanPath
            self.statusLabel.stringValue = "Picked \(cleanPath). Click Add to save."
        }
    }

    @objc func addPressed(_ sender: Any) {
        guard !busy else { return }
        let idx = max(0, min(kindPopup.indexOfSelectedItem, ExceptionKind.allCases.count - 1))
        let kind = ExceptionKind.allCases[idx]
        let val = inputField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !val.isEmpty else { statusLabel.stringValue = "Enter a bundle ID, prefix, or .app path first."; return }
        let displayVal = sanitize(val, limit: 120)
        busy = true
        listGeneration += 1
        let gen = listGeneration
        statusLabel.stringValue = "Saving…"
        render()
        DispatchQueue.global().async {
            let res = self.runner.addException(kind: kind, value: val)
            let updated = self.runner.listExceptions()
            DispatchQueue.main.async {
                self.busy = false
                if gen == self.listGeneration, let updated = updated { self.currentList = updated; self.onChange(updated) }
                if res.code == 0 {
                    self.inputField.stringValue = ""
                    self.statusLabel.stringValue = res.reason.isEmpty ? "Added \(displayVal)." : "\(displayVal): \(res.reason)."
                } else {
                    self.statusLabel.stringValue = res.reason.isEmpty ? "Could not add exception." : res.reason
                }
                self.render()
            }
        }
    }

    @objc func removePressed(_ sender: NSButton) {
        guard !busy, let list = currentList, sender.tag >= 0 && sender.tag < list.user.count else { return }
        let item = list.user[sender.tag]
        busy = true
        listGeneration += 1
        let gen = listGeneration
        statusLabel.stringValue = "Removing…"
        render()
        DispatchQueue.global().async {
            let res = self.runner.removeException(kind: item.kind, value: item.value)
            let updated = self.runner.listExceptions()
            DispatchQueue.main.async {
                self.busy = false
                if gen == self.listGeneration, let updated = updated { self.currentList = updated; self.onChange(updated) }
                self.statusLabel.stringValue = res.code == 0 ? "Removed \(item.value)." : (res.reason.isEmpty ? "Could not remove exception." : res.reason)
                self.render()
            }
        }
    }

    @objc func donePressed(_ sender: NSButton) {
        parentWindow?.endSheet(sheet)
    }
}

extension NSBox {
    static func separator(width: CGFloat = 1238) -> NSBox {
        let b = NSBox()
        b.boxType = .separator
        b.widthAnchor.constraint(equalToConstant: width).isActive = true
        return b
    }
}
