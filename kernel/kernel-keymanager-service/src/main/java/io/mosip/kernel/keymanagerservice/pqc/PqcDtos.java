package io.mosip.kernel.keymanagerservice.pqc;

import java.util.List;
import java.util.Map;

/**
 * Request and response records for the post-quantum APIs.
 * Binary fields are unpadded base64url.
 */
public final class PqcDtos {

	/** Utility holder. */
	private PqcDtos() {
	}

	/**
	 * Identifies a key owner and, optionally, a suite.
	 *
	 * @param applicationId application identifier
	 * @param referenceId reference identifier
	 * @param usage {@code ENCRYPT} or {@code SIGN}
	 * @param suite optional suite name; defaults come from configuration
	 */
	public record KeyRequest(String applicationId, String referenceId, String usage, String suite) {
	}

	/**
	 * Identifies one stored key.
	 *
	 * @param applicationId application identifier
	 * @param referenceId reference identifier
	 * @param keyId unpadded base64url key identifier
	 */
	public record KeyIdRequest(String applicationId, String referenceId, String keyId) {
	}

	/**
	 * Public metadata of a stored key. Private material is never returned.
	 *
	 * @param keyId key identifier
	 * @param applicationId application identifier
	 * @param referenceId reference identifier
	 * @param suite suite name
	 * @param usage ENCRYPT or SIGN
	 * @param backend backend that holds the private key
	 * @param status lifecycle state
	 * @param publicKey unpadded base64url public key
	 * @param createdAt generation instant
	 * @param expiresAt expiry instant
	 */
	public record KeyInfo(String keyId, String applicationId, String referenceId, String suite, String usage,
			String backend, String status, String publicKey, String createdAt, String expiresAt) {
	}

	/**
	 * Encrypt or decrypt request.
	 *
	 * @param applicationId application identifier
	 * @param referenceId reference identifier
	 * @param data payload or envelope
	 * @param aad optional additional authenticated data
	 * @param legacySalt optional legacy IV; rejected on encrypt
	 */
	public record CryptoRequest(String applicationId, String referenceId, String data, String aad, String legacySalt) {
		/** @return a redacted form that never includes payload bytes */
		@Override
		public String toString() {
			return "CryptoRequest[redacted]";
		}
	}

	/**
	 * Encrypt, decrypt, or sign result.
	 *
	 * @param keyId key that protected the data
	 * @param suite suite name
	 * @param data envelope, plaintext, or signed object
	 */
	public record CryptoResponse(String keyId, String suite, String data) {
		/** @return a redacted form that never includes payload bytes */
		@Override
		public String toString() {
			return "CryptoResponse[redacted]";
		}
	}

	/** Signed-object format. */
	public enum Format {
		/** Compact JWS. */
		JWS,
		/** COSE_Sign1. */
		COSE
	}

	/**
	 * For signing, data is the payload. For verification, data is the JWS text or the base64url COSE object.
	 *
	 * @param applicationId application identifier
	 * @param referenceId reference identifier
	 * @param format JWS or COSE
	 * @param data payload or signed object
	 */
	public record SignRequest(String applicationId, String referenceId, Format format, String data) {
		/** @return a redacted form that never includes payload bytes */
		@Override
		public String toString() {
			return "SignRequest[redacted]";
		}
	}

	/**
	 * Signature verification result.
	 *
	 * @param valid whether the signature verified
	 * @param keyId verifying key, or {@code null} when invalid
	 * @param suite suite name, or {@code null} when invalid
	 * @param payload recovered payload, or {@code null} when invalid
	 */
	public record VerifyResponse(boolean valid, String keyId, String suite, String payload) {
		/** @return validity only */
		@Override
		public String toString() {
			return "VerifyResponse[" + valid + "]";
		}
	}

	/**
	 * Public signing keys as AKP JWKs.
	 *
	 * @param keys JWK maps
	 */
	public record Jwks(List<Map<String, String>> keys) {
	}

	/** REENCRYPT uses a fresh data key. REWRAP_HEADER replaces only the key header and keeps the data key. */
	public enum MigrationMode {
		/** Decrypt and encrypt again under the active key. */
		REENCRYPT,
		/** Replace only the key header. */
		REWRAP_HEADER
	}

	/**
	 * One item in a migration batch.
	 *
	 * @param id caller-supplied identifier echoed in the result
	 * @param data envelope or legacy ciphertext
	 * @param aad optional AAD used by the original encryption
	 * @param legacySalt optional legacy IV
	 * @param timeStamp optional timestamp used to locate a legacy key
	 * @param legacyFormat required for REWRAP_HEADER of headers without VER_R2
	 */
	public record MigrationItem(String id, String data, String aad, String legacySalt,
			java.time.LocalDateTime timeStamp, EnvelopeFormatHint legacyFormat) {
		/** @return the item id only */
		@Override
		public String toString() {
			return "MigrationItem[" + id + "]";
		}
	}

	/** Required for REWRAP_HEADER of legacy headers that have no VER_R2 marker. */
	public enum EnvelopeFormatHint {
		/** Ciphertext followed by a 16-byte IV. */
		LEGACY_TRAILING_IV,
		/** Caller supplies the IV. */
		LEGACY_EXTERNAL_IV
	}

	/**
	 * Migration batch.
	 *
	 * @param applicationId application identifier
	 * @param referenceId reference identifier
	 * @param mode REENCRYPT or REWRAP_HEADER; defaults to REENCRYPT
	 * @param items items to migrate
	 */
	public record MigrationRequest(String applicationId, String referenceId, MigrationMode mode,
			List<MigrationItem> items) {
	}

	/**
	 * Per-item migration outcome.
	 *
	 * @param id item identifier
	 * @param migrated whether the item succeeded
	 * @param data migrated envelope, or {@code null} on failure
	 * @param errorCode error code, or {@code null} on success
	 */
	public record MigrationResult(String id, boolean migrated, String data, String errorCode) {
	}

	/**
	 * Migration batch result.
	 *
	 * @param keyId active encryption key
	 * @param results per-item outcomes
	 */
	public record MigrationResponse(String keyId, List<MigrationResult> results) {
	}
}
