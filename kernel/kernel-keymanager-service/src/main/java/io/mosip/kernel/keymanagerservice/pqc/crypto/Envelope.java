package io.mosip.kernel.keymanagerservice.pqc.crypto;

import static io.mosip.kernel.keymanagerservice.pqc.crypto.Bytes.*;
import static io.mosip.kernel.keymanagerservice.pqc.crypto.PqcException.Code.*;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;

/**
 * Versioned encryption envelope (big endian):
 * <pre>
 * "MPQC"(4) | version(1) | suite(2) | format(1) | keyId(32) | kemLength(2) | kemCiphertext | wrappedDek(40) | body
 * </pre>
 * Everything before wrappedDek is bound into the key-encryption key through HKDF, so the header
 * can be replaced without touching the body.
 */
public final class Envelope {

	/** Length of a key identifier in bytes. */
	public static final int KEY_ID_LENGTH = 32;
	/** Magic prefix identifying a PQC envelope. */
	private static final byte[] MAGIC = ascii("MPQC");
	/** Current envelope version. */
	private static final byte VERSION = 1;
	/** Bytes before the KEM ciphertext: magic, version, suite, format, key id, kem length. */
	private static final int FIXED = 42;
	/** Length of a VER_R2 AAD field. */
	private static final int LEGACY_AAD = 32;
	/** Length of a legacy trailing IV. */
	private static final int LEGACY_IV = 16;

	/** Body layout of the envelope. */
	public enum Format {
		/** body = nonce(12) || ciphertext || tag */
		NATIVE,
		/** VER_R2 body = aad(32) || ciphertext || tag; nonce is the first 12 bytes of aad */
		LEGACY_R2,
		/** body = ciphertext || tag || iv(16) */
		LEGACY_TRAILING_IV,
		/** body = ciphertext || tag; the caller supplies the iv */
		LEGACY_EXTERNAL_IV
	}

	/**
	 * Parsed envelope header.
	 *
	 * @param suite encryption suite
	 * @param format body layout
	 * @param keyId 32-byte key identifier
	 * @param kemCiphertext KEM ciphertext
	 * @param wrappedDek RFC 3394 wrapped data key
	 * @param bound bytes authenticated into the KEK, from magic through KEM ciphertext
	 * @param length byte length of the complete header including the wrapped DEK
	 */
	public record Header(PqcSuite suite, Format format, byte[] keyId, byte[] kemCiphertext, byte[] wrappedDek,
			byte[] bound, int length) {
	}

	/** Recovers the KEM shared secret from a ciphertext. */
	@FunctionalInterface
	public interface Decapsulator {
		/**
		 * @param kemCiphertext KEM ciphertext from the header
		 * @return the shared secret
		 */
		byte[] decapsulate(byte[] kemCiphertext);
	}

	/** Utility class. */
	private Envelope() {
	}

	/**
	 * @param data candidate bytes
	 * @return {@code true} when {@code data} starts with {@code MPQC}
	 */
	public static boolean isEnvelope(byte[] data) {
		return data != null && data.length >= MAGIC.length && Arrays.equals(data, 0, MAGIC.length, MAGIC, 0, MAGIC.length);
	}

	/**
	 * Builds a header around an existing 32-byte data key.
	 *
	 * @param suite encryption suite
	 * @param keyId 32-byte key identifier
	 * @param publicKey recipient public key
	 * @param format body layout
	 * @param dek 32-byte data key
	 * @return the complete header including the wrapped DEK
	 */
	public static byte[] wrapKey(PqcSuite suite, byte[] keyId, byte[] publicKey, Format format, byte[] dek) {
		requireLength(keyId, KEY_ID_LENGTH, INVALID_REQUEST);
		requireLength(dek, Primitives.AES_KEY_LENGTH, INVALID_REQUEST);
		Primitives.Encapsulation enc = Primitives.encapsulate(suite, publicKey);
		byte[] kek = null;
		try {
			ByteArrayOutputStream buffer = new ByteArrayOutputStream();
			DataOutputStream out = new DataOutputStream(buffer);
			out.write(MAGIC);
			out.writeByte(VERSION);
			out.writeShort(suite.id());
			out.writeByte(format.ordinal());
			out.write(keyId);
			out.writeShort(enc.ciphertext().length);
			out.write(enc.ciphertext());
			byte[] bound = buffer.toByteArray();
			kek = kek(enc.secret(), keyId, bound);
			return concat(bound, Primitives.wrap(kek, dek));
		} catch (IOException e) {
			throw new PqcException(CRYPTO_FAILURE, e);
		} finally {
			wipe(enc.secret(), kek);
		}
	}

	/**
	 * Derives the key-encryption key from the KEM secret and the bound header.
	 *
	 * @param secret KEM shared secret
	 * @param keyId key identifier, used as HKDF salt
	 * @param bound header bytes authenticated into the KEK
	 * @return a 32-byte KEK
	 */
	private static byte[] kek(byte[] secret, byte[] keyId, byte[] bound) {
		return Primitives.hkdf(secret, keyId, concat(ascii("MOSIP-PQC-KEK-v1"), bound));
	}

	/**
	 * Parses an envelope header.
	 *
	 * @param data envelope bytes
	 * @return the parsed header
	 * @throws PqcException if the envelope is malformed
	 */
	public static Header parse(byte[] data) {
		if (!isEnvelope(data) || data.length < FIXED || data[4] != VERSION) {
			throw new PqcException(DECRYPT_FAILED);
		}
		ByteBuffer in = ByteBuffer.wrap(data);
		PqcSuite suite = PqcSuite.fromId(in.getShort(5) & 0xffff);
		int format = in.get(7) & 0xff;
		int kemLength = in.getShort(40) & 0xffff;
		if (suite.usage() != PqcSuite.Usage.ENCRYPT || format >= Format.values().length
				|| kemLength != suite.outputLength()) {
			throw new PqcException(DECRYPT_FAILED);
		}
		int kemEnd = FIXED + kemLength;
		int end = kemEnd + Primitives.WRAPPED_KEY_LENGTH;
		if (data.length < end) {
			throw new PqcException(DECRYPT_FAILED);
		}
		return new Header(suite, Format.values()[format], slice(data, 8, 40), slice(data, FIXED, kemEnd),
				slice(data, kemEnd, end), slice(data, 0, kemEnd), end);
	}

	/**
	 * Recovers the data key. The caller must wipe it.
	 *
	 * @param header parsed header
	 * @param decapsulator private-key operation
	 * @return the 32-byte data key
	 */
	public static byte[] unwrapKey(Header header, Decapsulator decapsulator) {
		byte[] secret = null;
		byte[] kek = null;
		try {
			secret = decapsulator.decapsulate(header.kemCiphertext());
			kek = kek(secret, header.keyId(), header.bound());
			return Primitives.unwrap(kek, header.wrappedDek());
		} finally {
			wipe(secret, kek);
		}
	}

	/**
	 * Encrypts {@code plaintext} under a fresh data key and writes a native envelope.
	 *
	 * @param suite encryption suite
	 * @param keyId 32-byte key identifier
	 * @param publicKey recipient public key
	 * @param plaintext data to encrypt
	 * @param aad optional additional authenticated data
	 * @return the envelope
	 */
	public static byte[] encrypt(PqcSuite suite, byte[] keyId, byte[] publicKey, byte[] plaintext, byte[] aad) {
		byte[] dek = Primitives.newKey();
		byte[] nonce = Primitives.newNonce();
		try {
			byte[] header = wrapKey(suite, keyId, publicKey, Format.NATIVE, dek);
			return concat(header, nonce, Primitives.gcmEncrypt(dek, nonce, nativeAad(aad), plaintext));
		} finally {
			wipe(dek);
		}
	}

	/**
	 * Frames native AAD so that an empty caller AAD cannot collide with an omitted value.
	 *
	 * @param aad caller AAD, or {@code null}
	 * @return framed AAD
	 */
	private static byte[] nativeAad(byte[] aad) {
		return frame(ascii("MOSIP-PQC-AAD-v1"), aad == null ? new byte[0] : aad);
	}

	/**
	 * Opens the body that follows the header.
	 *
	 * @param header parsed header
	 * @param dek unwrapped data key
	 * @param data complete envelope
	 * @param offset start of the body
	 * @param aad caller AAD for native, trailing-IV, and external-IV formats
	 * @param legacyIv caller IV, required only for {@link Format#LEGACY_EXTERNAL_IV}
	 * @return the plaintext
	 * @throws PqcException if the body or supplied parameters are invalid
	 */
	public static byte[] openBody(Header header, byte[] dek, byte[] data, int offset, byte[] aad, byte[] legacyIv) {
		int length = data.length - offset;
		if (header.format() != Format.LEGACY_EXTERNAL_IV && legacyIv != null && legacyIv.length > 0) {
			throw new PqcException(INVALID_REQUEST, "salt is not applicable to this envelope");
		}
		switch (header.format()) {
			case NATIVE -> {
				require(length, Primitives.NONCE_LENGTH + Primitives.TAG_LENGTH);
				return Primitives.gcmDecrypt(dek, slice(data, offset, offset + 12), nativeAad(aad), data,
						offset + 12, length - 12);
			}
			case LEGACY_R2 -> {
				require(length, LEGACY_AAD + Primitives.TAG_LENGTH);
				if (aad != null && aad.length > 0) {
					throw new PqcException(INVALID_REQUEST, "aad is not applicable to this envelope");
				}
				return Primitives.gcmDecrypt(dek, slice(data, offset, offset + 12), slice(data, offset, offset + LEGACY_AAD),
						data, offset + LEGACY_AAD, length - LEGACY_AAD);
			}
			case LEGACY_TRAILING_IV -> {
				require(length, LEGACY_IV + Primitives.TAG_LENGTH);
				return Primitives.gcmDecrypt(dek, slice(data, data.length - LEGACY_IV, data.length), aad, data,
						offset, length - LEGACY_IV);
			}
			default -> {
				if (legacyIv == null || legacyIv.length == 0) {
					throw new PqcException(INVALID_REQUEST, "salt is required for this envelope");
				}
				return Primitives.gcmDecrypt(dek, legacyIv, aad, data, offset, length);
			}
		}
	}

	/**
	 * Requires a body to be at least {@code minimum} bytes.
	 *
	 * @param actual body length
	 * @param minimum required minimum
	 * @throws PqcException if the body is too short
	 */
	private static void require(int actual, int minimum) {
		if (actual < minimum) {
			throw new PqcException(DECRYPT_FAILED);
		}
	}
}
