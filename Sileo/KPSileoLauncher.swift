// Sileo/KPSileoLauncher.swift
import UIKit
import Evander

@objcMembers
final class KPSileoLauncher: NSObject, UITabBarControllerDelegate {
    static let shared = KPSileoLauncher()

    private static var prepared = false
    private weak var hostRootController: UIViewController?
    private weak var activeWindowRef: UIWindow?

    static func activeWindow() -> UIWindow? {
        if let cached = shared.activeWindowRef, cached.windowScene != nil {
            return cached
        }
        if #available(iOS 13.0, *) {
            let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            if let key = scenes.flatMap({ $0.windows }).first(where: { $0.isKeyWindow }) {
                return key
            }
            if let any = scenes.flatMap({ $0.windows }).first {
                return any
            }
        }
        return UIApplication.shared.windows.first
    }

    static func allWindows() -> [UIWindow] {
        if #available(iOS 13.0, *) {
            let wins = UIApplication.shared.connectedScenes
                .compactMap { $0 as? UIWindowScene }
                .flatMap { $0.windows }
            if !wins.isEmpty {
                return wins
            }
        }
        return UIApplication.shared.windows
    }

    static func tabBarController() -> UITabBarController? {
        if let root = activeWindow()?.rootViewController as? UITabBarController {
            return root
        }
        return TabBarController.singleton
    }

    static func modulePrefix() -> String {
        if let first = String(reflecting: DepictionBaseView.self).split(separator: ".").first {
            return String(first)
        }
        return "KexProofV6"
    }

    static var hasHostController: Bool {
        shared.hostRootController != nil
    }

    @objc static func prepareIfNeeded() {
        guard !prepared else { return }
        prepared = true

        EvanderNetworking.CACHE_FORCE = .libraryDirectory
        Evander.prepare()
        SileoThemeManager.shared.updateUserInterface()
        _ = RepoManager.shared
        _ = PackageListManager.shared
        _ = DatabaseManager.shared
        _ = DownloadManager.shared
        _ = LanguageHelper.shared

        NotificationCenter.default.addObserver(
            forName: SileoThemeManager.sileoChangedThemeNotification,
            object: nil,
            queue: .main
        ) { _ in
            updateTintColor()
            for window in allWindows() {
                for view in window.subviews {
                    view.removeFromSuperview()
                    window.addSubview(view)
                }
            }
        }
        updateTintColor()
    }

    @objc static func updateTintColor() {
        var tintColor = UIColor.tintColor
        if UIAccessibility.isInvertColorsEnabled {
            var red: CGFloat = 0
            var green: CGFloat = 0
            var blue: CGFloat = 0
            var alpha: CGFloat = 0
            tintColor.getRed(&red, green: &green, blue: &blue, alpha: &alpha)
            tintColor = UIColor(red: 1 - red, green: 1 - green, blue: 1 - blue, alpha: 1 - alpha)
        }

        UINavigationBar.appearance().tintColor = tintColor
        UIToolbar.appearance().tintColor = tintColor
        UISearchBar.appearance().tintColor = tintColor
        UITabBar.appearance().tintColor = tintColor
        UICollectionView.appearance().tintColor = tintColor
        UITableView.appearance().tintColor = tintColor
        DepictionBaseView.appearance().tintColor = tintColor
        activeWindow()?.tintColor = tintColor
    }

    @objc static func syncStagingState(rootlessStaged: Bool, sourcesData: Data?, dpkgStatusData: Data?) -> String {
        let fm = FileManager.default
        let docs = fm.documentDirectory
        var notes: [String] = []

        if rootlessStaged {
            let marker = docs.appendingPathComponent(".kp6_rootless")
            try? Data("procursus_rootless\n".utf8).write(to: marker, options: .atomic)
            notes.append("rootless=1")
        }

        let sourcesDst = docs.appendingPathComponent("sileo.sources")
        if let sourcesData = sourcesData, !sourcesData.isEmpty {
            do {
                try sourcesData.write(to: sourcesDst, options: .atomic)
                notes.append("sourcesSynced=\(sourcesData.count)B")
            } catch {
                notes.append("sourcesErr=\(error.localizedDescription)")
            }
        } else if !fm.fileExists(atPath: sourcesDst.path) {
            let starter = """
            Types: deb
            URIs: https://havoc.app/
            Suites: ./
            Components:

            Types: deb
            URIs: https://repo.chariz.com/
            Suites: ./
            Components:

            Types: deb
            URIs: https://apt.procurs.us/
            Suites: iphoneos-arm64/1800
            Components: main
            """
            try? Data(starter.utf8).write(to: sourcesDst, options: .atomic)
            notes.append("sourcesSeeded")
        }

        let dpkgDir = docs.appendingPathComponent("dpkg_dir")
        let statusDst = dpkgDir.appendingPathComponent("status")
        if let dpkgStatusData = dpkgStatusData, !dpkgStatusData.isEmpty {
            do {
                try fm.createDirectory(at: dpkgDir, withIntermediateDirectories: true)
                try dpkgStatusData.write(to: statusDst, options: .atomic)
                notes.append("dpkgStatusSynced=\(dpkgStatusData.count)B")
            } catch {
                notes.append("dpkgErr=\(error.localizedDescription)")
            }
        } else if rootlessStaged && !fm.fileExists(atPath: statusDst.path) {
            let starterStatus = """
            Package: org.coolstar.sileo
            Status: install ok installed
            Priority: optional
            Section: Packaging
            Architecture: iphoneos-arm64
            Version: 2.5.1
            Maintainer: Sileo Team
            Description: Embedded signed Sileo package manager for KexProofV6
            Name: Sileo (KexProofV6)

            """
            try? fm.createDirectory(at: dpkgDir, withIntermediateDirectories: true)
            try? Data(starterStatus.utf8).write(to: statusDst, options: .atomic)
            notes.append("dpkgStatusSeeded")
        }

        return notes.isEmpty ? "local-defaults" : notes.joined(separator: " ")
    }

    @objc static func launchFromWindow(_ window: UIWindow?) -> Bool {
        let work = { () -> Bool in
            guard let targetWindow = window ?? activeWindow() else {
                return false
            }
            shared.activeWindowRef = targetWindow
            if let existingRoot = targetWindow.rootViewController, !(existingRoot is TabBarController) {
                shared.hostRootController = existingRoot
            }

            prepareIfNeeded()

            let tabBarController: TabBarController
            if let existing = TabBarController.singleton {
                tabBarController = existing
            } else {
                let storyboard = UIStoryboard(name: "SileoMain", bundle: .main)
                guard let loaded = storyboard.instantiateInitialViewController() as? TabBarController else {
                    return false
                }
                tabBarController = loaded
                TabBarController.singleton = tabBarController
            }

            tabBarController.delegate = tabBarController
            tabBarController.tabBar._blurEnabled = true
            tabBarController.tabBar.tag = WHITE_BLUR_TAG

            if targetWindow.rootViewController !== tabBarController {
                UIView.transition(with: targetWindow, duration: 0.25, options: .transitionCrossDissolve) {
                    targetWindow.rootViewController = tabBarController
                }
            }
            targetWindow.makeKeyAndVisible()
            updateTintColor()
            SileoThemeManager.shared.updateUserInterface()

            if let featuredNav = tabBarController.viewControllers?.first as? UINavigationController,
               let featuredVC = featuredNav.viewControllers.first {
                installReturnButton(on: featuredVC)
            }
            return true
        }

        if Thread.isMainThread {
            return work()
        }
        var ok = false
        DispatchQueue.main.sync {
            ok = work()
        }
        return ok
    }

    @objc static func returnToKexProof() {
        let restore = {
            guard let targetWindow = activeWindow(),
                  let host = shared.hostRootController else {
                return
            }
            UIView.transition(with: targetWindow, duration: 0.25, options: .transitionCrossDissolve) {
                targetWindow.rootViewController = host
            }
            targetWindow.tintColor = UIColor.systemIndigo
            targetWindow.makeKeyAndVisible()
        }
        if Thread.isMainThread {
            restore()
        } else {
            DispatchQueue.main.async(execute: restore)
        }
    }

    static func installReturnButton(on viewController: UIViewController) {
        guard hasHostController else { return }
        if viewController.navigationItem.leftBarButtonItem == nil {
            viewController.navigationItem.leftBarButtonItem = UIBarButtonItem(
                title: "KexProof",
                style: .plain,
                target: shared,
                action: #selector(returnButtonAction)
            )
        }
    }

    @objc private func returnButtonAction() {
        KPSileoLauncher.returnToKexProof()
    }

    @objc static func handleOpenURL(_ url: URL) -> Bool {
        _ = launchFromWindow(nil)

        DispatchQueue.global(qos: .default).async {
            PackageListManager.shared.initWait()
            DispatchQueue.main.async {
                if url.scheme == "file" {
                    if url.pathExtension == "deb" {
                        guard let tbc = tabBarController(),
                              let featuredNav = tbc.viewControllers?.first as? UINavigationController,
                              let featuredView = featuredNav.viewControllers.first as? FeaturedViewController else {
                            return
                        }
                        guard let package = PackageListManager.shared.package(url: url) else {
                            let alert = UIAlertController(title: "Bad Deb", message: "The provided deb file could not be read", preferredStyle: .alert)
                            alert.addAction(UIAlertAction(title: "Ok", style: .cancel))
                            featuredView.present(alert, animated: true)
                            return
                        }
                        featuredView.showPackage(package)
                        tbc.selectedIndex = 0
                    } else {
                        guard let tbc = tabBarController(),
                              let vcs = tbc.viewControllers,
                              vcs.count > 2,
                              let sourcesSVC = vcs[2] as? UISplitViewController,
                              let sourcesNavNV = sourcesSVC.viewControllers.first as? SileoNavigationController,
                              let sourcesVC = sourcesNavNV.viewControllers.first as? SourcesViewController,
                              url.startAccessingSecurityScopedResource() else {
                            return
                        }
                        sourcesVC.importRepos(fromURL: url)
                        url.stopAccessingSecurityScopedResource()
                    }
                } else {
                    var presentModally = false
                    if let viewController = URLManager.viewController(url: url, isExternalOpen: true, presentModally: &presentModally) {
                        tabBarController()?.present(viewController, animated: true, completion: nil)
                    }
                }
            }
        }

        if url.host == "source" && url.scheme == "sileo" {
            guard let tbc = tabBarController(),
                  let vcs = tbc.viewControllers,
                  vcs.count > 2,
                  let sourcesSVC = vcs[2] as? UISplitViewController,
                  let sourcesNavNV = sourcesSVC.viewControllers.first as? SileoNavigationController,
                  let sourcesVC = sourcesNavNV.viewControllers.first as? SourcesViewController else {
                return false
            }
            tbc.selectedViewController = sourcesSVC
            sourcesVC.presentAddSourceEntryField(url: url.absoluteURL)
        }
        return true
    }
}
