//
//  KeychainStore.swift
//  Feather
//
//  harden: Phase 3 — secure storage.
//
//  Scope note: BatSign signs with an imported .p12 certificate (Zsign); it has
//  no Apple-ID login, so there is no "session / email" to persist here. The real
//  secret that must leave plaintext CoreData is the certificate's .p12 password
//  (today: CertificatePair.password, written in Storage+Certificate.swift). This
//  store holds that, keyed per certificate UUID.
//
//  If an Apple-ID / anisette flow is ever added (Phases 4–5 as originally drafted),
//  its session/identity tokens slot in via the reserved Key cases below — same API,
//  no changes needed. Left commented for now so the intent is on record.
//

import Foundation
import os

// MARK: - KeychainStore

/// Thin, correct wrapper over the generic-password Keychain class.
///
/// Guarantees required by the harden plan:
/// - Items are `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`: readable only
///   after the first unlock since boot, and never migrated to another device via
///   backup/restore.
/// - Nothing is ever written to `UserDefaults`.
/// - Failures throw and are logged; no call path can crash the app.
/// - Deletion happens only through `remove(_:)` (an item was intentionally
///   discarded, e.g. a certificate was removed) or `wipeAll()` (explicit logout).
///   No normal/refresh path deletes anything.
enum KeychainStore {

	// MARK: Keys

	/// Logical kinds of secret. The Keychain `account` is `key.rawValue` plus an
	/// optional caller scope (e.g. a certificate UUID), so several certificates
	/// can each keep their own password without colliding.
	enum Key: String {
		/// The `.p12` password for an imported signing certificate.
		/// Scope the call with the certificate's UUID.
		case certificatePassword = "cert.p12.password"

		// Reserved for a future Apple-ID flow (not used by BatSign today):
		// case session   = "appleid.session"
		// case identity  = "appleid.identity"
		// case email     = "appleid.email"
	}

	// MARK: Errors

	enum KeychainError: Error, CustomStringConvertible {
		/// A non-success `OSStatus` from the Security framework.
		case status(OSStatus)
		/// A value was found but could not be decoded as UTF-8.
		case decoding

		var description: String {
			switch self {
			case .status(let code):
				let msg = SecCopyErrorMessageString(code, nil) as String? ?? "unknown"
				return "Keychain OSStatus \(code): \(msg)"
			case .decoding:
				return "Keychain value was not valid UTF-8"
			}
		}
	}

	// MARK: Internals

	private static let log = Logger(subsystem: "app.batsign.ios", category: "keychain")

	/// Service bucket, derived at runtime so it tracks the bundle id regardless of
	/// what the target is finally renamed to.
	private static let service: String = {
		(Bundle.main.bundleIdentifier ?? "app.batsign.ios") + ".secure"
	}()

	private static func account(_ key: Key, scope: String?) -> String {
		guard let scope, !scope.isEmpty else { return key.rawValue }
		return "\(key.rawValue)#\(scope)"
	}

	private static func baseQuery(_ key: Key, scope: String?) -> [String: Any] {
		[
			kSecClass as String: kSecClassGenericPassword,
			kSecAttrService as String: service,
			kSecAttrAccount as String: account(key, scope: scope),
		]
	}

	// MARK: - Write

	/// Create or replace the secret for `key` (optionally scoped). Upsert: updates
	/// in place if present, otherwise adds. Throws on any Security error.
	static func set(_ value: Data, for key: Key, scope: String? = nil) throws {
		var query = baseQuery(key, scope: scope)

		let attributes: [String: Any] = [
			kSecValueData as String: value,
			kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
		]

		// Try update first to preserve the item and avoid errSecDuplicateItem.
		let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)

		switch updateStatus {
		case errSecSuccess:
			return
		case errSecItemNotFound:
			query.merge(attributes) { _, new in new }
			let addStatus = SecItemAdd(query as CFDictionary, nil)
			guard addStatus == errSecSuccess else {
				log.error("add failed for \(key.rawValue, privacy: .public): \(addStatus)")
				throw KeychainError.status(addStatus)
			}
		default:
			log.error("update failed for \(key.rawValue, privacy: .public): \(updateStatus)")
			throw KeychainError.status(updateStatus)
		}
	}

	/// Convenience: store a string secret as UTF-8.
	static func set(_ value: String, for key: Key, scope: String? = nil) throws {
		try set(Data(value.utf8), for: key, scope: scope)
	}

	// MARK: - Read

	/// Returns the raw secret, or `nil` if absent. Throws only on a real Security
	/// error (not on "not found").
	static func data(for key: Key, scope: String? = nil) throws -> Data? {
		var query = baseQuery(key, scope: scope)
		query[kSecReturnData as String] = true
		query[kSecMatchLimit as String] = kSecMatchLimitOne

		var item: CFTypeRef?
		let status = SecItemCopyMatching(query as CFDictionary, &item)

		switch status {
		case errSecSuccess:
			return item as? Data
		case errSecItemNotFound:
			return nil
		default:
			log.error("read failed for \(key.rawValue, privacy: .public): \(status)")
			throw KeychainError.status(status)
		}
	}

	/// Returns the secret decoded as UTF-8, or `nil` if absent.
	static func string(for key: Key, scope: String? = nil) throws -> String? {
		guard let data = try data(for: key, scope: scope) else { return nil }
		guard let string = String(data: data, encoding: .utf8) else {
			throw KeychainError.decoding
		}
		return string
	}

	/// Non-throwing probe for UI/decision code that just needs a yes/no.
	static func exists(_ key: Key, scope: String? = nil) -> Bool {
		let result = try? data(for: key, scope: scope) // Data?? → flatten
		return (result ?? nil) != nil
	}

	// MARK: - Delete (intentional only)

	/// Remove a single secret. Call this when the owning object is deliberately
	/// discarded (e.g. a certificate is deleted) — never from a refresh/retry path.
	/// A missing item is treated as success.
	static func remove(_ key: Key, scope: String? = nil) throws {
		let status = SecItemDelete(baseQuery(key, scope: scope) as CFDictionary)
		guard status == errSecSuccess || status == errSecItemNotFound else {
			log.error("delete failed for \(key.rawValue, privacy: .public): \(status)")
			throw KeychainError.status(status)
		}
	}

	/// Remove every secret this app owns. Explicit logout ONLY. Not called by any
	/// automatic flow — a dead server or failed refresh must never reach this.
	static func wipeAll() throws {
		let query: [String: Any] = [
			kSecClass as String: kSecClassGenericPassword,
			kSecAttrService as String: service,
		]
		let status = SecItemDelete(query as CFDictionary)
		guard status == errSecSuccess || status == errSecItemNotFound else {
			log.error("wipeAll failed: \(status)")
			throw KeychainError.status(status)
		}
		log.notice("wipeAll completed (explicit logout)")
	}
}

// MARK: - Certificate password convenience

extension KeychainStore {
	/// Store a certificate's `.p12` password, keyed by the certificate UUID.
	static func setCertificatePassword(_ password: String, certUUID: String) throws {
		try set(password, for: .certificatePassword, scope: certUUID)
	}

	/// Read a certificate's `.p12` password, or `nil` if none is stored.
	static func certificatePassword(certUUID: String) throws -> String? {
		try string(for: .certificatePassword, scope: certUUID)
	}

	/// Drop a certificate's `.p12` password (call when the certificate is deleted).
	static func removeCertificatePassword(certUUID: String) throws {
		try remove(.certificatePassword, scope: certUUID)
	}
}
