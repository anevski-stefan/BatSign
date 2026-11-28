//
//  CertificatePair+Keychain.swift
//  Feather
//
//  harden: Phase 3 wiring — move the .p12 password out of plaintext CoreData.
//
//  The CoreData `password` attribute is kept for one release so existing installs
//  keep signing (read-only legacy fallback), but new writes never populate it and
//  the launch migration nils any lingering value. The attribute can be dropped in
//  a later model version once all installs have migrated.
//

import CoreData
import OSLog

// MARK: - CertificatePair password resolution

extension CertificatePair {
	/// The `.p12` password. Source of truth is the Keychain (keyed by this cert's
	/// `uuid`); the legacy plaintext CoreData `password` is used only as a
	/// read-only fallback for certs that predate the migration. Pure read — no
	/// side effects — so it is safe from any signing/revokage path.
	var resolvedPassword: String? {
		if let uuid, let stored = try? KeychainStore.certificatePassword(certUUID: uuid) {
			return stored
		}
		return password // legacy fallback; nil once migrated
	}
}

// MARK: - One-time migration

extension Storage {
	private static let _keychainLog = Logger(subsystem: "app.batsign.ios", category: "keychain")

	/// Moves any lingering plaintext `.p12` passwords from CoreData into the
	/// Keychain and clears the CoreData copies. Idempotent and cheap: certs with no
	/// plaintext value are skipped, so after the first successful run it does
	/// nothing. Runs on the main-queue viewContext (same queue every other write
	/// uses).
	func migrateCertificatePasswordsToKeychain() {
		let work = {
			let certs = self.getAllCertificates()
			var migrated = 0

			for cert in certs {
				guard let legacy = cert.password, !legacy.isEmpty else { continue }

				if let uuid = cert.uuid {
					do {
						try KeychainStore.setCertificatePassword(legacy, certUUID: uuid)
						cert.password = nil // drop plaintext only after a successful write
						migrated += 1
					} catch {
						// Keep the plaintext value; resolvedPassword still falls back to
						// it, so signing keeps working. Retried on the next launch.
						Self._keychainLog.error("cert password migration failed for \(uuid, privacy: .public)")
					}
				}
			}

			if migrated > 0 {
				_ = self.saveContext()
				Self._keychainLog.notice("migrated \(migrated, privacy: .public) cert password(s) to Keychain")
			}
		}

		if Thread.isMainThread {
			work()
		} else {
			DispatchQueue.main.async(execute: work)
		}
	}
}
