package io.mosip.kernel.keymanagerservice.pqc.crypto;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.DrbgParameters;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/**
 * Byte, digest, and encoding helpers used by the post-quantum subsystem.
 * All binary fields that leave the service are unpadded base64url.
 */
public final class Bytes {

	/** Utility class. */
	private Bytes() {
	}

	/**
	 * Creates a 256-bit Hash-DRBG instance personalised for this subsystem.
	 *
	 * @return a thread-safe {@link SecureRandom}
	 * @throws PqcException if the SUN DRBG provider is unavailable
	 */
	public static SecureRandom newRandom() {
		try {
			return SecureRandom.getInstance("DRBG", DrbgParameters.instantiation(256,
					DrbgParameters.Capability.RESEED_ONLY, ascii("MOSIP-PQC")), "SUN");
		} catch (GeneralSecurityException e) {
			throw new PqcException(PqcException.Code.CRYPTO_FAILURE, e);
		}
	}

	/**
	 * Fills a fresh array from {@code random}.
	 *
	 * @param random source of randomness
	 * @param length number of bytes to draw
	 * @return a new array of {@code length} bytes
	 */
	public static byte[] random(SecureRandom random, int length) {
		byte[] out = new byte[length];
		random.nextBytes(out);
		return out;
	}

	/**
	 * Overwrites each non-null array with zeros.
	 *
	 * @param arrays arrays that may contain key material
	 */
	public static void wipe(byte[]... arrays) {
		for (byte[] a : arrays) {
			if (a != null) {
				Arrays.fill(a, (byte) 0);
			}
		}
	}

	/**
	 * Concatenates arrays in order.
	 *
	 * @param parts arrays to join
	 * @return a new array holding every part
	 */
	public static byte[] concat(byte[]... parts) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		for (byte[] p : parts) {
			out.writeBytes(p);
		}
		return out.toByteArray();
	}

	/**
	 * Unambiguous encoding: every part is prefixed with its 32-bit big-endian length.
	 *
	 * @param parts arrays to frame
	 * @return the framed encoding
	 */
	public static byte[] frame(byte[]... parts) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		for (byte[] p : parts) {
			out.writeBytes(ByteBuffer.allocate(4).putInt(p.length).array());
			out.writeBytes(p);
		}
		return out.toByteArray();
	}

	/**
	 * Encodes {@code s} as US-ASCII.
	 *
	 * @param s ASCII text
	 * @return the encoded bytes
	 */
	public static byte[] ascii(String s) {
		return s.getBytes(StandardCharsets.US_ASCII);
	}

	/**
	 * Encodes {@code s} as UTF-8.
	 *
	 * @param s text
	 * @return the encoded bytes
	 */
	public static byte[] utf8(String s) {
		return s.getBytes(StandardCharsets.UTF_8);
	}

	/**
	 * Copies a half-open range.
	 *
	 * @param a source array
	 * @param from inclusive start
	 * @param to exclusive end
	 * @return the slice
	 */
	public static byte[] slice(byte[] a, int from, int to) {
		return Arrays.copyOfRange(a, from, to);
	}

	/**
	 * Requires {@code a} to be non-null and exactly {@code length} bytes.
	 *
	 * @param a candidate array
	 * @param length required length
	 * @param code error to raise on mismatch
	 * @return {@code a}
	 * @throws PqcException if the length does not match
	 */
	public static byte[] requireLength(byte[] a, int length, PqcException.Code code) {
		if (a == null || a.length != length) {
			throw new PqcException(code);
		}
		return a;
	}

	/**
	 * SHA-384 digest.
	 *
	 * @param data input
	 * @return 48-byte digest
	 */
	public static byte[] sha384(byte[] data) {
		return digest("SHA-384", data);
	}

	/**
	 * SHA-256 digest.
	 *
	 * @param data input
	 * @return 32-byte digest
	 */
	public static byte[] sha256(byte[] data) {
		return digest("SHA-256", data);
	}

	/**
	 * Computes a JCA digest.
	 *
	 * @param alg digest algorithm name
	 * @param data input
	 * @return the digest
	 * @throws PqcException if the algorithm is unavailable
	 */
	private static byte[] digest(String alg, byte[] data) {
		try {
			return MessageDigest.getInstance(alg).digest(data);
		} catch (GeneralSecurityException e) {
			throw new PqcException(PqcException.Code.CRYPTO_FAILURE, e);
		}
	}

	/**
	 * Unpadded base64url encoding.
	 *
	 * @param data bytes to encode
	 * @return the encoding
	 */
	public static String b64(byte[] data) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
	}

	/**
	 * Strict, canonical, unpadded base64url decoding. Rejects padding, whitespace,
	 * the standard alphabet, and non-canonical encodings.
	 *
	 * @param s candidate text
	 * @param code error to raise when {@code s} is not canonical
	 * @return the decoded bytes
	 * @throws PqcException if {@code s} is not canonical unpadded base64url
	 */
	public static byte[] unb64(String s, PqcException.Code code) {
		if (s == null || s.indexOf('=') >= 0) {
			throw new PqcException(code);
		}
		try {
			byte[] out = Base64.getUrlDecoder().decode(s);
			if (!b64(out).equals(s)) {
				throw new PqcException(code);
			}
			return out;
		} catch (IllegalArgumentException e) {
			throw new PqcException(code);
		}
	}
}
