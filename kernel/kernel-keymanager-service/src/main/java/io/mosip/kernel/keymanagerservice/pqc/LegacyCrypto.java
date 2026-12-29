package io.mosip.kernel.keymanagerservice.pqc;

import static io.mosip.kernel.keymanagerservice.pqc.crypto.Bytes.*;
import static io.mosip.kernel.keymanagerservice.pqc.crypto.PqcException.Code.*;

import java.util.Arrays;
import java.util.Base64;

import io.mosip.kernel.core.util.CryptoUtil;
import io.mosip.kernel.cryptomanager.constant.CryptomanagerConstant;
import io.mosip.kernel.cryptomanager.dto.CryptomanagerRequestDto;
import io.mosip.kernel.cryptomanager.service.CryptomanagerService;
import io.mosip.kernel.cryptomanager.util.CryptomanagerUtils;
import io.mosip.kernel.keymanagerservice.pqc.crypto.Envelope;
import io.mosip.kernel.keymanagerservice.pqc.crypto.PqcException;
import io.mosip.kernel.keymanagerservice.pqc.crypto.Primitives;

/**
 * Read-only bridge to RSA-protected data produced by the existing Cryptomanager.
 */
class LegacyCrypto {

	/** Length of a thumbprint plus RSA-OAEP session-key header. */
	private static final int KEY_LENGTH = CryptomanagerConstant.THUMBPRINT_LENGTH
			+ CryptomanagerConstant.ENCRYPTED_SESSION_KEY_LENGTH;

	/**
	 * Unwrapped legacy header.
	 *
	 * @param format body layout implied by the header or the caller
	 * @param dek 32-byte data key
	 */
	record Unwrapped(Envelope.Format format, byte[] dek) {
	}

	/** Existing decrypt service. */
	private final CryptomanagerService service;
	/** Existing key-unwrap helper. */
	private final CryptomanagerUtils utils;

	/**
	 * @param service legacy decrypt service
	 * @param utils legacy key unwrap helper
	 */
	LegacyCrypto(CryptomanagerService service, CryptomanagerUtils utils) {
		this.service = service;
		this.utils = utils;
	}

	/**
	 * Decodes standard or URL-safe base64, matching the encodings accepted by legacy clients.
	 *
	 * @param data encoded text
	 * @return the decoded bytes
	 * @throws PqcException if {@code data} is not valid base64
	 */
	static byte[] lenientDecode(String data) {
		try {
			return data.indexOf('+') >= 0 || data.indexOf('/') >= 0
					? Base64.getDecoder().decode(data) : Base64.getUrlDecoder().decode(data);
		} catch (IllegalArgumentException e) {
			throw new PqcException(DECRYPT_FAILED);
		}
	}

	/**
	 * Builds a Cryptomanager request for {@code item}.
	 *
	 * @param app application identifier
	 * @param ref reference identifier
	 * @param item migration item
	 * @return a populated request
	 */
	private static CryptomanagerRequestDto request(String app, String ref, PqcDtos.MigrationItem item) {
		CryptomanagerRequestDto dto = new CryptomanagerRequestDto();
		dto.setApplicationId(app);
		dto.setReferenceId(ref);
		dto.setTimeStamp(item.timeStamp());
		dto.setPrependThumbprint(true);
		return dto;
	}

	/**
	 * Decrypts a legacy RSA envelope through the existing Cryptomanager.
	 *
	 * @param app application identifier
	 * @param ref reference identifier
	 * @param item migration item holding the ciphertext
	 * @return the plaintext
	 * @throws PqcException if decryption fails
	 */
	byte[] decrypt(String app, String ref, PqcDtos.MigrationItem item) {
		CryptomanagerRequestDto dto = request(app, ref, item);
		byte[] raw = lenientDecode(item.data().trim());
		String aad = normalize(item.aad());
		String salt = normalize(item.legacySalt());
		if (aad != null && salt == null && hasMarker(raw)) {
			throw new PqcException(INVALID_REQUEST, "VER_R2 data carries its own aad");
		}
		dto.setData(CryptoUtil.encodeToURLSafeBase64(raw));
		dto.setAad(aad);
		dto.setSalt(salt);
		try {
			return CryptoUtil.decodeURLSafeBase64(service.decrypt(dto).getData());
		} catch (RuntimeException e) {
			throw new PqcException(DECRYPT_FAILED);
		}
	}

	/**
	 * Re-encodes optional legacy fields as unpadded URL-safe base64, or {@code null} when blank.
	 *
	 * @param s caller-supplied AAD or salt
	 * @return normalised encoding, or {@code null}
	 */
	private static String normalize(String s) {
		return s == null || s.isBlank() ? null : CryptoUtil.encodeToURLSafeBase64(lenientDecode(s.trim()));
	}

	/**
	 * @param data decoded ciphertext
	 * @return {@code true} when {@code data} starts with the VER_R2 marker
	 */
	private static boolean hasMarker(byte[] data) {
		byte[] marker = CryptomanagerConstant.VERSION_RSA_2048;
		return data.length >= marker.length && Arrays.equals(data, 0, marker.length, marker, 0, marker.length);
	}

	/**
	 * Unwraps only the legacy key header: {@code [VER_R2] | thumbprint | RSA-OAEP(dek)}.
	 *
	 * @param app application identifier
	 * @param ref reference identifier
	 * @param item migration item holding the header
	 * @return the data key and inferred body format
	 * @throws PqcException if the header cannot be unwrapped
	 */
	Unwrapped unwrapHeader(String app, String ref, PqcDtos.MigrationItem item) {
		byte[] header = lenientDecode(item.data().trim());
		byte[] marker = CryptomanagerConstant.VERSION_RSA_2048;
		boolean r2 = header.length == KEY_LENGTH + marker.length && hasMarker(header);
		Envelope.Format format;
		if (r2) {
			if (item.legacyFormat() != null) {
				throw new PqcException(INVALID_REQUEST, "legacyFormat must be omitted for VER_R2 data");
			}
			format = Envelope.Format.LEGACY_R2;
			header = slice(header, marker.length, header.length);
		} else {
			// Older 1.1.x data has no thumbprint.
			requireLength(header, header.length == CryptomanagerConstant.ENCRYPTED_SESSION_KEY_LENGTH
					? header.length : KEY_LENGTH, DECRYPT_FAILED);
			if (item.legacyFormat() == null) {
				throw new PqcException(INVALID_REQUEST, "legacyFormat is required");
			}
			format = Envelope.Format.valueOf(item.legacyFormat().name());
		}
		CryptomanagerRequestDto dto = request(app, ref, item);
		dto.setData(CryptoUtil.encodeToURLSafeBase64(header));
		try {
			return new Unwrapped(format, requireLength(utils.getDecryptedSymmetricKey(dto).getEncoded(),
					Primitives.AES_KEY_LENGTH, DECRYPT_FAILED));
		} catch (RuntimeException e) {
			throw new PqcException(DECRYPT_FAILED);
		}
	}
}
