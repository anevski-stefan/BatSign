//
//  BSSignedBundleVerifier.swift
//  Feather
//
//  harden: Phase 7 — verify a freshly-signed bundle before handing it to iOS.
//
//  zsign's own failure modes are already caught (ZsignHandler `_confirm`). What is
//  not caught is a "successful" sign that produced a broken bundle — an empty or
//  missing executable, an unreadable Info.plist. Installing that over a working app
//  is the damage Phase 7 forbids. This runs between sign and install; on failure
//  the caller skips BOTH the install and the retire of the old build, so the
//  existing app and its Library row are left exactly as they were.
//
//  On-device there is no `codesign`, so this is a structural check, not a
//  cryptographic one. It is deliberately conservative: it blocks only on breakage
//  that makes an install impossible, and never on anything a valid sign could
//  plausibly produce, so it cannot turn a good sign into a failed install. A
//  missing code-signature directory is logged but not treated as fatal.
//

import Foundation
import OSLog

enum BSSignedBundleVerifier {
	private static let log = Logger(subsystem: "app.batsign.ios", category: "verify")

	enum Failure: Error, CustomStringConvertible {
		case missingBundle
		case unreadableInfoPlist
		case missingExecutableName
		case missingExecutable(String)
		case emptyExecutable(String)

		var description: String {
			switch self {
			case .missingBundle:          return "the signed .app bundle is missing"
			case .unreadableInfoPlist:    return "Info.plist is missing or unreadable"
			case .missingExecutableName:  return "Info.plist has no CFBundleExecutable"
			case .missingExecutable(let name): return "the executable '\(name)' is missing"
			case .emptyExecutable(let name):   return "the executable '\(name)' is empty"
			}
		}
	}

	/// Structurally verify a signed `.app` bundle. Returns `.success` when the
	/// bundle is installable, `.failure` with the reason otherwise.
	static func verify(appBundle: URL?) -> Result<Void, Failure> {
		let fm = FileManager.default

		guard
			let appBundle,
			let values = try? appBundle.resourceValues(forKeys: [.isDirectoryKey]),
			values.isDirectory == true
		else {
			return .failure(.missingBundle)
		}

		// Info.plist must parse and name the executable.
		let infoURL = appBundle.appendingPathComponent("Info.plist")
		guard let info = NSDictionary(contentsOf: infoURL) as? [String: Any] else {
			return .failure(.unreadableInfoPlist)
		}
		guard let executable = info["CFBundleExecutable"] as? String, !executable.isEmpty else {
			return .failure(.missingExecutableName)
		}

		// The named executable must exist and be non-empty.
		let execURL = appBundle.appendingPathComponent(executable)
		guard fm.fileExists(atPath: execURL.path) else {
			return .failure(.missingExecutable(executable))
		}
		let execSize = ((try? fm.attributesOfItem(atPath: execURL.path))?[.size] as? NSNumber)?.intValue ?? 0
		guard execSize > 0 else {
			return .failure(.emptyExecutable(executable))
		}

		// Soft check: a top-level code signature should be present. Logged, not
		// fatal — the exact layout varies and a false block here would break every
		// install, which is worse than the case this guards against.
		let codeResources = appBundle.appendingPathComponent("_CodeSignature/CodeResources")
		if !fm.fileExists(atPath: codeResources.path) {
			log.notice("verify: no top-level _CodeSignature/CodeResources in \(appBundle.lastPathComponent, privacy: .public) — installing anyway")
		}

		return .success(())
	}
}
