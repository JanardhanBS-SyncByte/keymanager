package io.mosip.kernel.keymanagerservice.pqc.crypto;

import io.mosip.kernel.keymanagerservice.exception.KeymanagerServiceException;

/**
 * Error raised by the post-quantum subsystem. Messages never carry key material.
 */
public class PqcException extends KeymanagerServiceException {

	/** Serialization identifier. */
	private static final long serialVersionUID = 1L;

	/**
	 * Stable error codes returned to API clients.
	 */
	public enum Code {
		/** Request failed validation. */
		INVALID_REQUEST("KER-PQC-001", "Invalid request"),
		/** Suite is unknown, disabled, or below the configured policy. */
		UNSUPPORTED_SUITE("KER-PQC-002", "Unsupported or disallowed algorithm suite"),
		/** Caller is unauthenticated or not allowed to use this application key. */
		ACCESS_DENIED("KER-PQC-003", "Access to this key is not allowed"),
		/** No usable key exists for the request. */
		KEY_NOT_FOUND("KER-PQC-004", "No usable key found"),
		/** Lifecycle transition is not allowed from the current state. */
		INVALID_STATE("KER-PQC-005", "Operation not allowed in the current key state"),
		/** Envelope could not be opened. */
		DECRYPT_FAILED("KER-PQC-006", "Decryption failed"),
		/** JWS or COSE object is malformed. */
		INVALID_SIGNATURE_OBJECT("KER-PQC-007", "Malformed signed object"),
		/** A cryptographic primitive failed. */
		CRYPTO_FAILURE("KER-PQC-008", "Cryptographic operation failed"),
		/** PQC configuration is incomplete or inconsistent. */
		CONFIG_ERROR("KER-PQC-009", "Invalid post-quantum configuration");

		/** Wire error code, for example {@code KER-PQC-001}. */
		final String code;
		/** Default message that never includes secrets. */
		final String message;

		/**
		 * @param code wire error code
		 * @param message default message
		 */
		Code(String code, String message) {
			this.code = code;
			this.message = message;
		}

		/**
		 * @return the wire error code
		 */
		public String code() {
			return code;
		}
	}

	/** Reason that produced this exception. */
	private final Code reason;

	/**
	 * Creates an exception with the default message for {@code reason}.
	 *
	 * @param reason error code
	 */
	public PqcException(Code reason) {
		super(reason.code, reason.message);
		this.reason = reason;
	}

	/**
	 * Creates an exception whose message appends a non-secret detail.
	 *
	 * @param reason error code
	 * @param detail short explanation safe to return to the caller
	 */
	public PqcException(Code reason, String detail) {
		super(reason.code, reason.message + ": " + detail);
		this.reason = reason;
	}

	/**
	 * Creates an exception that records an underlying failure without exposing it
	 * in the client message.
	 *
	 * @param reason error code
	 * @param cause underlying failure
	 */
	public PqcException(Code reason, Throwable cause) {
		super(reason.code, reason.message, cause);
		this.reason = reason;
	}

	/**
	 * @return the reason code
	 */
	public Code reason() {
		return reason;
	}
}
