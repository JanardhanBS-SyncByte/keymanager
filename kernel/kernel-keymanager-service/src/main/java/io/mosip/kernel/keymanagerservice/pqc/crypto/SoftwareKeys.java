package io.mosip.kernel.keymanagerservice.pqc.crypto;

import static io.mosip.kernel.keymanagerservice.pqc.crypto.Bytes.*;
import static io.mosip.kernel.keymanagerservice.pqc.crypto.PqcException.Code.*;

import java.util.Arrays;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;

/**
 * Software private keys in raw form: a 32-byte ML-DSA seed, or a 64-byte ML-KEM seed followed
 * by the raw ECDH secret. Only reachable by backends.
 */
final class SoftwareKeys {

	/** Length of an ML-KEM seed. */
	static final int KEM_SEED = 64;

	/** Utility class. */
	private SoftwareKeys() {
	}

	/**
	 * Draws a fresh private key for {@code suite}.
	 *
	 * @param suite algorithm suite
	 * @return raw private material
	 */
	static byte[] generate(PqcSuite suite) {
		if (suite.usage() == PqcSuite.Usage.SIGN) {
			return random(Primitives.RANDOM, 32);
		}
		byte[] seed = random(Primitives.RANDOM, KEM_SEED);
		if (!suite.isHybrid()) {
			return seed;
		}
		byte[] trad = Primitives.ecdhGenerate(suite.ecdh());
		try {
			return concat(seed, trad);
		} finally {
			wipe(seed, trad);
		}
	}

	/**
	 * Requires {@code secret} to have the length expected for {@code suite}.
	 *
	 * @param suite algorithm suite
	 * @param secret raw private material
	 */
	private static void check(PqcSuite suite, byte[] secret) {
		int expected = suite.usage() == PqcSuite.Usage.SIGN ? 32
				: KEM_SEED + (suite.isHybrid() ? suite.ecdh().secretLength : 0);
		requireLength(secret, expected, CRYPTO_FAILURE);
	}

	/**
	 * Derives the raw public key from {@code secret}.
	 *
	 * @param suite algorithm suite
	 * @param secret raw private material
	 * @return the public key
	 */
	static byte[] publicKey(PqcSuite suite, byte[] secret) {
		check(suite, secret);
		if (suite.usage() == PqcSuite.Usage.SIGN) {
			MLDSAPrivateKeyParameters key = Primitives.dsaPrivate(suite, secret);
			try {
				return key.getPublicKey();
			} finally {
				key.destroy();
			}
		}
		byte[] seed = slice(secret, 0, KEM_SEED);
		byte[] trad = slice(secret, KEM_SEED, secret.length);
		MLKEMPrivateKeyParameters key = Primitives.kemPrivate(suite.kem(), seed);
		try {
			byte[] pub = key.getPublicKey();
			return suite.isHybrid() ? concat(pub, Primitives.ecdhPublic(suite.ecdh(), trad)) : pub;
		} finally {
			key.destroy();
			wipe(seed, trad);
		}
	}

	/**
	 * Requires {@code secret} to match {@code publicKey}.
	 *
	 * @param suite algorithm suite
	 * @param secret raw private material
	 * @param publicKey expected public key
	 */
	static void requireMatch(PqcSuite suite, byte[] secret, byte[] publicKey) {
		if (!Arrays.equals(publicKey(suite, secret), publicKey)) {
			throw new PqcException(CRYPTO_FAILURE);
		}
	}

	/**
	 * Decapsulates with software private material.
	 *
	 * @param suite encryption suite
	 * @param secret raw private material
	 * @param publicKey raw public key
	 * @param ciphertext KEM ciphertext
	 * @return the shared secret
	 */
	static byte[] decapsulate(PqcSuite suite, byte[] secret, byte[] publicKey, byte[] ciphertext) {
		check(suite.require(PqcSuite.Usage.ENCRYPT), secret);
		byte[] seed = slice(secret, 0, KEM_SEED);
		byte[] trad = slice(secret, KEM_SEED, secret.length);
		MLKEMPrivateKeyParameters key = Primitives.kemPrivate(suite.kem(), seed);
		try {
			return Primitives.decapsulate(suite, publicKey, ciphertext, new Primitives.Components() {
				/** {@inheritDoc} */
				@Override
				public byte[] mlkemDecapsulate(byte[] ct) {
					return new MLKEMExtractor(key).extractSecret(ct);
				}

				/** {@inheritDoc} */
				@Override
				public byte[] ecdh(byte[] peer) {
					return Primitives.ecdhAgree(suite.ecdh(), trad, peer);
				}
			});
		} finally {
			key.destroy();
			wipe(seed, trad);
		}
	}
}
