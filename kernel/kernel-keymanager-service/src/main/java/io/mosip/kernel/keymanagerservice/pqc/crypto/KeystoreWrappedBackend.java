package io.mosip.kernel.keymanagerservice.pqc.crypto;

import static io.mosip.kernel.keymanagerservice.pqc.crypto.Bytes.*;
import static io.mosip.kernel.keymanagerservice.pqc.crypto.PqcException.Code.*;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;

import io.mosip.kernel.core.keymanager.spi.ECKeyStore;

/**
 * Protects software PQC private keys with an AES-256 key that stays inside the configured keystore (HSM).
 * <p>
 * The keystore acts only as a pseudorandom function on a 32-byte random salt, which every HSM that
 * MOSIP supports can do. A fresh per-record key is derived with HKDF-SHA512 and the private key is
 * sealed with AES-256-GCM, authenticating its metadata and public key.
 * <p>
 * Layout: version(1) | aliasLength(1) | alias | salt(32) | nonce(12) | ciphertext+tag
 */
public final class KeystoreWrappedBackend implements PqcKeyBackend {

	/** Backend identifier persisted with each sealed key. */
	public static final String ID = "WRAPPED";
	/** Sealed-blob version. */
	private static final byte VERSION = 1;
	/** Salt and PRF output length in bytes. */
	private static final int SALT = 32;

	/** Keystore that holds the wrapping key. */
	private final ECKeyStore keyStore;
	/** Alias used when sealing new keys. */
	private final String activeAlias;

	/**
	 * @param keyStore keystore holding the wrapping key
	 * @param activeAlias alias of an AES-256 wrapping key
	 * @throws PqcException if the alias is invalid or the key is unavailable
	 */
	public KeystoreWrappedBackend(ECKeyStore keyStore, String activeAlias) {
		this.keyStore = keyStore;
		this.activeAlias = activeAlias;
		if (activeAlias == null || !activeAlias.matches("[A-Za-z0-9._-]{1,64}")) {
			throw new PqcException(CONFIG_ERROR, "invalid wrapping key alias");
		}
		wrappingKey(activeAlias);
	}

	/** {@inheritDoc} */
	@Override
	public String id() {
		return ID;
	}

	/**
	 * Loads the wrapping key and requires it to be AES-256.
	 *
	 * @param alias key alias
	 * @return the wrapping key
	 * @throws PqcException if the key is missing or not AES-256
	 */
	private SecretKey wrappingKey(String alias) {
		SecretKey key;
		try {
			key = keyStore.getSymmetricKey(alias);
		} catch (RuntimeException e) {
			throw new PqcException(CONFIG_ERROR, "wrapping key is not available in the keystore");
		}
		if (key == null || !"AES".equalsIgnoreCase(key.getAlgorithm())
				|| (key.getEncoded() != null && key.getEncoded().length != Primitives.AES_KEY_LENGTH)) {
			throw new PqcException(CONFIG_ERROR, "wrapping key must be AES-256");
		}
		return key;
	}

	/** {@inheritDoc} */
	@Override
	public Generated generate(PqcSuite suite, byte[] context) {
		byte[] secret = SoftwareKeys.generate(suite);
		try {
			byte[] publicKey = SoftwareKeys.publicKey(suite, secret);
			selfTest(suite, secret, publicKey);
			return new Generated(publicKey, seal(secret, publicKey, context));
		} finally {
			wipe(secret);
		}
	}

	/**
	 * Confirms that a freshly generated key pair can sign or decapsulate before it is stored.
	 *
	 * @param suite algorithm suite
	 * @param secret raw private material
	 * @param publicKey matching public key
	 * @throws PqcException if the self-test fails
	 */
	private static void selfTest(PqcSuite suite, byte[] secret, byte[] publicKey) {
		if (suite.usage() == PqcSuite.Usage.SIGN) {
			byte[] message = ascii("MOSIP-PQC-SELFTEST");
			if (!Primitives.verify(suite, publicKey, message, Primitives.sign(suite, secret, message))) {
				throw new PqcException(CRYPTO_FAILURE);
			}
			return;
		}
		Primitives.Encapsulation enc = Primitives.encapsulate(suite, publicKey);
		byte[] again = SoftwareKeys.decapsulate(suite, secret, publicKey, enc.ciphertext());
		try {
			if (!java.security.MessageDigest.isEqual(enc.secret(), again)) {
				throw new PqcException(CRYPTO_FAILURE);
			}
		} finally {
			wipe(enc.secret(), again);
		}
	}

	/**
	 * Seals {@code secret} under the currently configured wrapping key.
	 *
	 * @param secret raw private material
	 * @param publicKey matching public key, bound as AAD
	 * @param context metadata bound as AAD
	 * @return the sealed blob
	 */
	byte[] seal(byte[] secret, byte[] publicKey, byte[] context) {
		byte[] alias = ascii(activeAlias);
		byte[] salt = random(Primitives.RANDOM, SALT);
		byte[] header = concat(new byte[] { VERSION, (byte) alias.length }, alias, salt);
		byte[] nonce = Primitives.newNonce();
		byte[] aad = aad(header, publicKey, context);
		byte[] kek = derive(activeAlias, salt, header);
		try {
			return concat(header, nonce, Primitives.gcmEncrypt(kek, nonce, aad, secret));
		} finally {
			wipe(kek);
		}
	}

	/**
	 * Opens a sealed blob, authenticating {@code publicKey} and {@code context}.
	 *
	 * @param sealed sealed blob
	 * @param publicKey matching public key
	 * @param context bound metadata
	 * @return raw private material; the caller wipes it
	 * @throws PqcException if authentication fails
	 */
	private byte[] open(byte[] sealed, byte[] publicKey, byte[] context) {
		if (sealed == null || sealed.length < 2 || sealed[0] != VERSION) {
			throw new PqcException(CRYPTO_FAILURE);
		}
		int aliasEnd = 2 + (sealed[1] & 0xff);
		int headerEnd = aliasEnd + SALT;
		int body = headerEnd + Primitives.NONCE_LENGTH;
		if (sealed.length < body + Primitives.TAG_LENGTH) {
			throw new PqcException(CRYPTO_FAILURE);
		}
		byte[] header = slice(sealed, 0, headerEnd);
		String alias = new String(sealed, 2, aliasEnd - 2, StandardCharsets.US_ASCII);
		byte[] kek = derive(alias, slice(sealed, aliasEnd, headerEnd), header);
		try {
			return Primitives.gcmDecrypt(kek, slice(sealed, headerEnd, body), aad(header, publicKey, context),
					sealed, body, sealed.length - body);
		} catch (PqcException e) {
			throw new PqcException(CRYPTO_FAILURE);
		} finally {
			wipe(kek);
		}
	}

	/**
	 * Moves a sealed private key under the currently configured wrapping key.
	 *
	 * @param sealed existing sealed blob
	 * @param publicKey matching public key
	 * @param context bound metadata
	 * @return a newly sealed blob
	 */
	public byte[] rewrap(byte[] sealed, byte[] publicKey, byte[] context) {
		byte[] secret = open(sealed, publicKey, context);
		try {
			return seal(secret, publicKey, context);
		} finally {
			wipe(secret);
		}
	}

	/**
	 * Frames AAD that binds the sealed header, public key, and owner metadata.
	 *
	 * @param header sealed header
	 * @param publicKey public key
	 * @param context owner metadata
	 * @return AAD bytes
	 */
	private static byte[] aad(byte[] header, byte[] publicKey, byte[] context) {
		return frame(ascii("MOSIP-PQC-SEAL-v1"), header, publicKey, context);
	}

	/**
	 * Derives a per-record KEK by using the wrapping key as a PRF on {@code salt}.
	 *
	 * @param alias wrapping-key alias recorded in the blob
	 * @param salt 32-byte random salt
	 * @param header sealed header bound into HKDF info
	 * @return a 32-byte KEK; the caller wipes it
	 */
	private byte[] derive(String alias, byte[] salt, byte[] header) {
		byte[] prf = null;
		try {
			SecretKey key = wrappingKey(alias);
			// One AES block encryption per half of the random salt, executed by the keystore provider.
			Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding", keyStore.getKeystoreProviderName()); // NOSONAR PRF on random input
			cipher.init(Cipher.ENCRYPT_MODE, key);
			prf = cipher.doFinal(salt);
			requireLength(prf, SALT, CRYPTO_FAILURE);
			return Primitives.hkdf(prf, salt, concat(ascii("MOSIP-PQC-WRAP-v1"), header));
		} catch (GeneralSecurityException e) {
			throw new PqcException(CRYPTO_FAILURE, e);
		} finally {
			wipe(prf);
		}
	}

	/** {@inheritDoc} */
	@Override
	public byte[] decapsulate(PqcSuite suite, byte[] publicKey, byte[] sealed, byte[] context, byte[] ciphertext) {
		byte[] secret = open(sealed, publicKey, context);
		try {
			return SoftwareKeys.decapsulate(suite, secret, publicKey, ciphertext);
		} finally {
			wipe(secret);
		}
	}

	/** {@inheritDoc} */
	@Override
	public byte[] sign(PqcSuite suite, byte[] publicKey, byte[] sealed, byte[] context, byte[] message) {
		byte[] secret = open(sealed, publicKey, context);
		try {
			return Primitives.sign(suite, secret, message);
		} finally {
			wipe(secret);
		}
	}

	/**
	 * {@inheritDoc}
	 * The sealed key exists only in the database; the caller erases it there.
	 */
	@Override
	public void destroy(byte[] sealed) {
		// The sealed key exists only in the database; the caller erases it there.
	}
}
