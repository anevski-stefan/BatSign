//
//  BSRenewalWatchdog.swift
//  Feather
//
//  harden: Phase 9 — staleness watchdog for silent renewal starvation.
//
//  Every failure notification in the app is tied to a failure *event*. The most
//  dangerous case for "14 days unattended" has no event: iOS never grants the
//  background refresh time, `checkRenewals` never runs, and a signature quietly
//  expires. Nothing failed, so nothing is reported.
//
//  This watchdog closes that gap. Renewal is meant to fire at `renewThresholdDays`
//  (default 3 days before expiry). If a signed app is still on its old certificate
//  within `warningWindow` of expiry, renewal has clearly not landed for ~2 days —
//  almost always because the background path never ran — and the user is told to
//  open the app so a foreground renewal can happen in time.
//

import CoreData
import OSLog

@MainActor
enum BSRenewalWatchdog {
	private static let log = Logger(subsystem: "app.batsign.ios", category: "watchdog")

	/// Warn when a signature expires within this window yet the app is still on the
	/// old certificate. Comfortably inside the 3-day renew threshold, so reaching it
	/// means renewal has been failing to complete, not that it simply hasn't started.
	static let warningWindow: TimeInterval = 24 * 3600

	/// UserDefaults key holding the set of already-warned `uuid@expiry` stamps, so a
	/// given approaching expiry is announced once rather than every check cycle.
	private static let warnedKey = "BatSign.renewalWarnedStamps"

	struct Warning {
		let title: String
		let body: String
		let identifier: String
	}

	/// Inspect `apps` and return the warnings that should be posted now. Dedup state
	/// is updated internally (the returned warnings are marked as warned), and stale
	/// stamps for apps/expiries no longer present are pruned. Pure except for that
	/// dedup bookkeeping — the caller posts the warnings via its own notifier.
	///
	/// Must run on the main queue: it reads `Signed` / `CertificatePair` managed
	/// objects, which belong to the main-confined viewContext.
	static func check(apps: [Signed], autoRenewEnabled: Bool) -> [Warning] {
		// If the user turned renewal off, an expiring signature is their choice,
		// not a starved background task — don't nag.
		guard autoRenewEnabled else { return [] }

		let now = Date()
		var warned = Set(UserDefaults.standard.stringArray(forKey: warnedKey) ?? [])
		var warnings: [Warning] = []
		var live: Set<String> = []

		for app in apps {
			guard
				let uuid = app.uuid,
				let cert = app.certificate,
				!cert.revoked,                       // revocation has its own self-heal path
				let expiration = cert.expiration
			else { continue }

			// New certificate → new expiry → new stamp, so a renewed app that later
			// approaches expiry again gets a fresh warning.
			let stamp = "\(uuid)@\(Int(expiration.timeIntervalSince1970))"
			live.insert(stamp)

			let remaining = expiration.timeIntervalSince(now)
			guard remaining <= warningWindow else { continue } // negative = already expired
			guard !warned.contains(stamp) else { continue }

			let name = app.name ?? app.identifier ?? "App"
			let body: String
			if remaining <= 0 {
				body = String.localized("%@'s signature has expired. Open BatSign to re-sign it.", arguments: name)
			} else {
				let hours = max(1, Int(remaining / 3600))
				body = String.localized("%@'s signature expires in about %dh and hasn't renewed in the background. Open BatSign to renew it.", arguments: name, hours)
			}

			warnings.append(Warning(
				title: String.localized("Renewal is overdue"),
				body: body,
				identifier: "watchdog.\(stamp)"
			))
			warned.insert(stamp)
			log.notice("renewal overdue for \(uuid, privacy: .public): \(Int(remaining), privacy: .public)s left")
		}

		// Hygiene: drop stamps whose app/expiry no longer exists (renewed, deleted),
		// so the set tracks only currently-relevant expiries instead of growing
		// without bound.
		let pruned = warned.intersection(live)
		if pruned != warned || !warnings.isEmpty {
			UserDefaults.standard.set(Array(pruned), forKey: warnedKey)
		}

		return warnings
	}
}
