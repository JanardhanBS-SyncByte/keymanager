package io.mosip.kernel.keymanagerservice.pqc;

import java.time.Instant;
import io.mosip.kernel.keymanagerservice.pqc.crypto.Bytes;
import io.mosip.kernel.keymanagerservice.pqc.crypto.PqcSuite;

/**
 * In-memory view of one row in {@code pqc_key_store}.
 *
 * @param keyId SHA-256 commitment to owner, suite and public key
 * @param applicationId application identifier
 * @param referenceId reference identifier
 * @param suite algorithm suite
 * @param backend backend identifier
 * @param status lifecycle state
 * @param publicKey raw public key
 * @param material sealed private key or token handle; {@code null} once destroyed
 * @param created generation time
 * @param expires expiry time
 */
record PqcKeyRecord(byte[] keyId, String applicationId, String referenceId, PqcSuite suite, String backend,
		Status status, byte[] publicKey, byte[] material, Instant created, Instant expires) {

	/** Lifecycle of a stored key. */
	enum Status {
		/** Encrypt/sign and decrypt/verify. */
		ACTIVE,
		/** Decrypt/verify only. */
		RETIRED,
		/** No use permitted. */
		REVOKED,
		/** Private material erased. */
		DESTROYED
	}

	/**
	 * Metadata authenticated together with the private key.
	 *
	 * @param app application identifier
	 * @param ref reference identifier
	 * @param suite algorithm suite
	 * @return framed context bytes
	 */
	static byte[] context(String app, String ref, PqcSuite suite) {
		return Bytes.frame(Bytes.utf8(app), Bytes.utf8(ref), Bytes.utf8(suite.suiteName()));
	}

	/**
	 * @return the context for this record
	 */
	byte[] context() {
		return context(applicationId, referenceId, suite);
	}

	/**
	 * The key id commits to owner, suite and public key.
	 *
	 * @param app application identifier
	 * @param ref reference identifier
	 * @param suite algorithm suite
	 * @param publicKey raw public key
	 * @return 32-byte key identifier
	 */
	static byte[] idFor(String app, String ref, PqcSuite suite, byte[] publicKey) {
		return Bytes.sha256(Bytes.frame(Bytes.ascii("MOSIP-PQC-KEYID-v1"), context(app, ref, suite), publicKey));
	}

	/**
	 * @return {@code true} when the key may still decrypt or verify
	 */
	boolean usableForRead() {
		return status == Status.ACTIVE || status == Status.RETIRED;
	}
}
