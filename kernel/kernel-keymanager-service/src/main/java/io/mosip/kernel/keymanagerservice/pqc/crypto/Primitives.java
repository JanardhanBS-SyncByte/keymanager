package io.mosip.kernel.keymanagerservice.pqc.crypto;

import static io.mosip.kernel.keymanagerservice.pqc.crypto.Bytes.*;
import static io.mosip.kernel.keymanagerservice.pqc.crypto.PqcException.Code.*;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.agreement.ECDHBasicAgreement;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.engines.RFC3394WrapEngine;
import org.bouncycastle.crypto.generators.ECKeyPairGenerator;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.util.PublicKeyFactory;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.math.ec.FixedPointCombMultiplier;
import org.bouncycastle.util.BigIntegers;

/**
 * Low-level operations on raw encodings.
 * Public operations only; private operations are package-private.
 */
public final class Primitives {

	/** AES-256 key length in bytes. */
	public static final int AES_KEY_LENGTH = 32;
	/** RFC 3394 wrapped AES-256 key length in bytes. */
	public static final int WRAPPED_KEY_LENGTH = 40;
	/** AES-GCM nonce length in bytes. */
	public static final int NONCE_LENGTH = 12;
	/** AES-GCM authentication tag length in bytes. */
	public static final int TAG_LENGTH = 16;

	/** Shared 256-bit Hash-DRBG. */
	static final SecureRandom RANDOM = Bytes.newRandom();

	/** NIST P-384 domain parameters. */
	private static final ECDomainParameters P384 = ECNamedDomainParameters.lookup(
			org.bouncycastle.asn1.sec.SECObjectIdentifiers.secp384r1);
	/** NIST P-521 domain parameters. */
	private static final ECDomainParameters P521 = ECNamedDomainParameters.lookup(
			org.bouncycastle.asn1.sec.SECObjectIdentifiers.secp521r1);

	/** Utility class. */
	private Primitives() {
	}

	/**
	 * Result of an encapsulation. The caller must wipe {@link #secret}.
	 *
	 * @param ciphertext KEM ciphertext, including the traditional component when hybrid
	 * @param secret 32-byte shared secret
	 */
	public record Encapsulation(byte[] ciphertext, byte[] secret) {
		/** @return a redacted form that never includes the secret */
		@Override
		public String toString() {
			return "Encapsulation[redacted]";
		}
	}

	// ---------------------------------------------------------------- KEM

	/**
	 * Encapsulates to {@code publicKey} using {@code suite}.
	 *
	 * @param suite encryption suite
	 * @param publicKey raw public key
	 * @return ciphertext and shared secret
	 * @throws PqcException if the suite or public key is invalid
	 */
	public static Encapsulation encapsulate(PqcSuite suite, byte[] publicKey) {
		validatePublicKey(suite.require(PqcSuite.Usage.ENCRYPT), publicKey);
		MLKEMPublicKeyParameters mlPublic = new MLKEMPublicKeyParameters(kemParams(suite.kem()),
				slice(publicKey, 0, suite.kem().publicKeyLength));
		SecretWithEncapsulation ml = new MLKEMGenerator(RANDOM).generateEncapsulated(mlPublic);
		byte[] mlSecret = ml.getSecret();
		byte[] mlCt = ml.getEncapsulation();
		if (!suite.isHybrid()) {
			return new Encapsulation(mlCt, mlSecret);
		}
		byte[] tradPublic = slice(publicKey, suite.kem().publicKeyLength, publicKey.length);
		byte[] ephemeral = null;
		byte[] tradSecret = null;
		try {
			ephemeral = ecdhGenerate(suite.ecdh());
			byte[] tradCt = ecdhPublic(suite.ecdh(), ephemeral);
			tradSecret = ecdhAgree(suite.ecdh(), ephemeral, tradPublic);
			return new Encapsulation(concat(mlCt, tradCt), combine(suite, mlSecret, tradSecret, tradCt, tradPublic));
		} finally {
			wipe(mlSecret, ephemeral, tradSecret);
		}
	}

	/** Decapsulation driven by component operations, wherever the component private keys live. */
	public interface Components {
		/**
		 * Decapsulates the ML-KEM component.
		 *
		 * @param ciphertext ML-KEM ciphertext
		 * @return the ML-KEM shared secret
		 */
		byte[] mlkemDecapsulate(byte[] ciphertext);

		/**
		 * Computes the traditional shared secret with {@code peerPublicKey}.
		 *
		 * @param peerPublicKey ephemeral traditional public key
		 * @return the traditional shared secret
		 */
		byte[] ecdh(byte[] peerPublicKey);
	}

	/**
	 * Decapsulates {@code ciphertext} with operations supplied by {@code components}.
	 *
	 * @param suite encryption suite
	 * @param publicKey raw public key bound to the private key
	 * @param ciphertext KEM ciphertext
	 * @param components private operations
	 * @return the 32-byte shared secret
	 * @throws PqcException if the ciphertext, key, or component secret is invalid
	 */
	public static byte[] decapsulate(PqcSuite suite, byte[] publicKey, byte[] ciphertext, Components components) {
		suite.require(PqcSuite.Usage.ENCRYPT);
		requireLength(publicKey, suite.publicKeyLength(), CRYPTO_FAILURE);
		requireLength(ciphertext, suite.outputLength(), DECRYPT_FAILED);
		int kemCt = suite.kem().ciphertextLength;
		byte[] mlSecret = null;
		byte[] tradSecret = null;
		try {
			if (!suite.isHybrid()) {
				return checkSecret(components.mlkemDecapsulate(ciphertext), AES_KEY_LENGTH);
			}
			byte[] tradCt = slice(ciphertext, kemCt, ciphertext.length);
			byte[] tradPublic = slice(publicKey, suite.kem().publicKeyLength, publicKey.length);
			if (suite.ecdh().isNist()) {
				decodePoint(suite.ecdh(), tradCt, DECRYPT_FAILED);
			}
			mlSecret = checkSecret(components.mlkemDecapsulate(slice(ciphertext, 0, kemCt)), AES_KEY_LENGTH);
			tradSecret = checkSecret(components.ecdh(tradCt), suite.ecdh().secretLength);
			return combine(suite, mlSecret, tradSecret, tradCt, tradPublic);
		} catch (PqcException e) {
			throw e;
		} catch (RuntimeException e) {
			throw new PqcException(DECRYPT_FAILED);
		} finally {
			wipe(mlSecret, tradSecret);
		}
	}

	/**
	 * Rejects a missing, wrong-length, or all-zero component secret.
	 *
	 * @param secret candidate secret
	 * @param length required length
	 * @return {@code secret}
	 * @throws PqcException if the secret is unusable
	 */
	private static byte[] checkSecret(byte[] secret, int length) {
		if (secret == null || secret.length != length || org.bouncycastle.util.Arrays.areAllZeroes(secret, 0, length)) {
			wipe(secret);
			throw new PqcException(DECRYPT_FAILED);
		}
		return secret;
	}

	/**
	 * Composite combiner: {@code ss = SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label)}.
	 *
	 * @param suite hybrid suite
	 * @param mlSecret ML-KEM shared secret
	 * @param tradSecret traditional shared secret
	 * @param tradCt traditional ciphertext (ephemeral public key)
	 * @param tradPublic recipient traditional public key
	 * @return the 32-byte combined secret
	 */
	static byte[] combine(PqcSuite suite, byte[] mlSecret, byte[] tradSecret, byte[] tradCt, byte[] tradPublic) {
		SHA3Digest digest = new SHA3Digest(256);
		for (byte[] part : new byte[][] { mlSecret, tradSecret, tradCt, tradPublic, suite.label() }) {
			digest.update(part, 0, part.length);
		}
		byte[] out = new byte[32];
		digest.doFinal(out, 0);
		return out;
	}

	/**
	 * Validates the length and encodings of a public key.
	 *
	 * @param suite algorithm suite
	 * @param publicKey raw public key
	 * @throws PqcException if the key is malformed
	 */
	public static void validatePublicKey(PqcSuite suite, byte[] publicKey) {
		requireLength(publicKey, suite.publicKeyLength(), INVALID_REQUEST);
		if (suite.usage() == PqcSuite.Usage.SIGN) {
			return;
		}
		// FIPS 203 section 7.2 modulus check: every 12-bit coefficient must be below q.
		for (int i = 0; i < suite.kem().publicKeyLength - 32; i += 3) {
			int b0 = publicKey[i] & 0xff, b1 = publicKey[i + 1] & 0xff, b2 = publicKey[i + 2] & 0xff;
			if ((b0 | ((b1 & 0x0f) << 8)) >= 3329 || ((b1 >> 4) | (b2 << 4)) >= 3329) {
				throw new PqcException(INVALID_REQUEST, "invalid ML-KEM public key");
			}
		}
		if (suite.isHybrid()) {
			byte[] trad = slice(publicKey, suite.kem().publicKeyLength, publicKey.length);
			if (suite.ecdh().isNist()) {
				decodePoint(suite.ecdh(), trad, INVALID_REQUEST);
			} else if (org.bouncycastle.util.Arrays.areAllZeroes(trad, 0, trad.length)) {
				throw new PqcException(INVALID_REQUEST, "invalid public key");
			}
		}
	}

	/**
	 * Maps a KEM enumeration value to Bouncy Castle parameters.
	 *
	 * @param kem ML-KEM parameter set
	 * @return Bouncy Castle parameters
	 */
	private static MLKEMParameters kemParams(PqcSuite.Kem kem) {
		return kem == PqcSuite.Kem.MLKEM_1024 ? MLKEMParameters.ml_kem_1024 : MLKEMParameters.ml_kem_768;
	}

	/**
	 * Builds an ML-KEM private key from a 64-byte seed.
	 * The seed is copied because {@code destroy()} wipes the array held by the key object.
	 *
	 * @param kem ML-KEM parameter set
	 * @param seed 64-byte seed
	 * @return the private key
	 */
	static MLKEMPrivateKeyParameters kemPrivate(PqcSuite.Kem kem, byte[] seed) {
		// Copied because destroy() wipes the array held by the key object.
		return new MLKEMPrivateKeyParameters(kemParams(kem), requireLength(seed, 64, CRYPTO_FAILURE).clone());
	}

	// ---------------------------------------------------------------- ECDH

	/**
	 * @param ecdh NIST curve
	 * @return domain parameters for {@code ecdh}
	 */
	private static ECDomainParameters domain(PqcSuite.Ecdh ecdh) {
		return ecdh == PqcSuite.Ecdh.P384 ? P384 : P521;
	}

	/**
	 * Draws a fresh traditional private scalar.
	 *
	 * @param ecdh traditional component
	 * @return the private scalar or X25519/X448 secret
	 */
	static byte[] ecdhGenerate(PqcSuite.Ecdh ecdh) {
		if (!ecdh.isNist()) {
			return random(RANDOM, ecdh.secretLength);
		}
		ECKeyPairGenerator generator = new ECKeyPairGenerator();
		generator.init(new ECKeyGenerationParameters(domain(ecdh), RANDOM));
		AsymmetricCipherKeyPair pair = generator.generateKeyPair();
		return BigIntegers.asUnsignedByteArray(ecdh.secretLength, ((ECPrivateKeyParameters) pair.getPrivate()).getD());
	}

	/**
	 * Builds a NIST private key from a scalar, rejecting values outside {@code [1, n)}.
	 *
	 * @param ecdh NIST curve
	 * @param secret private scalar
	 * @return the private key
	 * @throws PqcException if the scalar is out of range
	 */
	static ECPrivateKeyParameters ecPrivate(PqcSuite.Ecdh ecdh, byte[] secret) {
		BigInteger d = new BigInteger(1, requireLength(secret, ecdh.secretLength, CRYPTO_FAILURE));
		if (d.signum() <= 0 || d.compareTo(domain(ecdh).getN()) >= 0) {
			throw new PqcException(CRYPTO_FAILURE);
		}
		return new ECPrivateKeyParameters(d, domain(ecdh));
	}

	/**
	 * Derives the traditional public key from {@code secret}.
	 *
	 * @param ecdh traditional component
	 * @param secret private scalar or Montgomery secret
	 * @return the raw public key
	 */
	static byte[] ecdhPublic(PqcSuite.Ecdh ecdh, byte[] secret) {
		return switch (ecdh) {
			case X25519 -> new X25519PrivateKeyParameters(secret).generatePublicKey().getEncoded();
			case X448 -> new X448PrivateKeyParameters(secret).generatePublicKey().getEncoded();
			default -> new FixedPointCombMultiplier().multiply(domain(ecdh).getG(), ecPrivate(ecdh, secret).getD())
					.getEncoded(false);
		};
	}

	/**
	 * Decodes an uncompressed NIST point and rejects infinity, invalid points, and non-canonical encodings.
	 *
	 * @param ecdh NIST curve
	 * @param encoded uncompressed point
	 * @param code error to raise on failure
	 * @return the decoded point
	 * @throws PqcException if the point is invalid
	 */
	private static ECPoint decodePoint(PqcSuite.Ecdh ecdh, byte[] encoded, PqcException.Code code) {
		if (encoded.length != ecdh.publicKeyLength || encoded[0] != 0x04) {
			throw new PqcException(code);
		}
		try {
			ECPoint point = domain(ecdh).getCurve().decodePoint(encoded);
			if (point.isInfinity() || !point.isValid() || !Arrays.equals(point.getEncoded(false), encoded)) {
				throw new PqcException(code);
			}
			return point;
		} catch (IllegalArgumentException e) {
			throw new PqcException(code);
		}
	}

	/**
	 * Computes the traditional shared secret.
	 *
	 * @param ecdh traditional component
	 * @param secret local private scalar
	 * @param peer peer public key
	 * @return the shared secret
	 * @throws PqcException if agreement fails
	 */
	static byte[] ecdhAgree(PqcSuite.Ecdh ecdh, byte[] secret, byte[] peer) {
		byte[] out = new byte[ecdh.secretLength];
		try {
			switch (ecdh) {
				case X25519 -> new X25519PrivateKeyParameters(secret).generateSecret(new X25519PublicKeyParameters(peer), out, 0);
				case X448 -> new X448PrivateKeyParameters(secret).generateSecret(new X448PublicKeyParameters(peer), out, 0);
				default -> {
					ECDHBasicAgreement agreement = new ECDHBasicAgreement();
					agreement.init(ecPrivate(ecdh, secret));
					BigInteger z = agreement.calculateAgreement(
							new ECPublicKeyParameters(decodePoint(ecdh, peer, DECRYPT_FAILED), domain(ecdh)));
					return BigIntegers.asUnsignedByteArray(ecdh.secretLength, z);
				}
			}
		} catch (IllegalStateException | IllegalArgumentException e) {
			throw new PqcException(DECRYPT_FAILED);
		}
		return out;
	}

	// ---------------------------------------------------------------- ML-DSA

	/**
	 * @param suite signature suite
	 * @return Bouncy Castle ML-DSA parameters
	 */
	private static MLDSAParameters dsaParams(PqcSuite suite) {
		return suite == PqcSuite.MLDSA_87 ? MLDSAParameters.ml_dsa_87 : MLDSAParameters.ml_dsa_65;
	}

	/**
	 * Builds an ML-DSA private key from a 32-byte seed.
	 * The seed is copied because {@code destroy()} wipes the array held by the key object.
	 *
	 * @param suite signature suite
	 * @param seed 32-byte seed
	 * @return the private key
	 */
	static MLDSAPrivateKeyParameters dsaPrivate(PqcSuite suite, byte[] seed) {
		// Copied because destroy() wipes the array held by the key object.
		return new MLDSAPrivateKeyParameters(dsaParams(suite), requireLength(seed, 32, CRYPTO_FAILURE).clone());
	}

	/**
	 * Hedged (randomized) pure ML-DSA with an empty context.
	 *
	 * @param suite signature suite
	 * @param seed 32-byte private seed
	 * @param message message to sign
	 * @return the signature
	 * @throws PqcException if signing fails
	 */
	static byte[] sign(PqcSuite suite, byte[] seed, byte[] message) {
		MLDSAPrivateKeyParameters key = dsaPrivate(suite.require(PqcSuite.Usage.SIGN), seed);
		try {
			MLDSASigner signer = new MLDSASigner();
			signer.init(true, new ParametersWithRandom(key, RANDOM));
			signer.update(message, 0, message.length);
			return signer.generateSignature();
		} catch (CryptoException e) {
			throw new PqcException(CRYPTO_FAILURE, e);
		} finally {
			key.destroy();
		}
	}

	/**
	 * Verifies a pure ML-DSA signature. Returns {@code false} for any malformed input.
	 *
	 * @param suite signature suite
	 * @param publicKey raw public key
	 * @param message signed message
	 * @param signature candidate signature
	 * @return {@code true} only when the signature verifies
	 */
	public static boolean verify(PqcSuite suite, byte[] publicKey, byte[] message, byte[] signature) {
		if (suite.usage() != PqcSuite.Usage.SIGN || publicKey == null || publicKey.length != suite.publicKeyLength()
				|| signature == null || signature.length != suite.outputLength()) {
			return false;
		}
		try {
			MLDSASigner verifier = new MLDSASigner();
			verifier.init(false, new MLDSAPublicKeyParameters(dsaParams(suite), publicKey));
			verifier.update(message, 0, message.length);
			return verifier.verifySignature(signature);
		} catch (RuntimeException e) {
			return false;
		}
	}

	// ---------------------------------------------------------------- JCA encodings

	/**
	 * Builds traditional public-key parameters from a raw encoding.
	 *
	 * @param ecdh traditional component
	 * @param raw raw public key
	 * @return Bouncy Castle parameters
	 */
	static AsymmetricKeyParameter publicParams(PqcSuite.Ecdh ecdh, byte[] raw) {
		return switch (ecdh) {
			case X25519 -> new X25519PublicKeyParameters(raw);
			case X448 -> new X448PublicKeyParameters(raw);
			default -> new ECPublicKeyParameters(decodePoint(ecdh, raw, DECRYPT_FAILED), domain(ecdh));
		};
	}

	/**
	 * Encodes public-key parameters as SubjectPublicKeyInfo.
	 *
	 * @param params public-key parameters
	 * @return SPKI encoding
	 * @throws PqcException if encoding fails
	 */
	static byte[] toSpki(AsymmetricKeyParameter params) {
		try {
			return SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(params).getEncoded();
		} catch (java.io.IOException e) {
			throw new PqcException(CRYPTO_FAILURE, e);
		}
	}

	/**
	 * Extracts the raw public key from an SPKI encoding.
	 *
	 * @param spki SubjectPublicKeyInfo
	 * @return the raw public key
	 * @throws PqcException if the encoding is not a supported algorithm
	 */
	static byte[] rawPublic(byte[] spki) {
		try {
			AsymmetricKeyParameter p = PublicKeyFactory.createKey(spki);
			return switch (p) {
				case MLKEMPublicKeyParameters k -> k.getEncoded();
				case MLDSAPublicKeyParameters k -> k.getEncoded();
				case ECPublicKeyParameters k -> k.getQ().getEncoded(false);
				case X25519PublicKeyParameters k -> k.getEncoded();
				case X448PublicKeyParameters k -> k.getEncoded();
				default -> throw new PqcException(CRYPTO_FAILURE);
			};
		} catch (java.io.IOException | IllegalArgumentException e) {
			throw new PqcException(CRYPTO_FAILURE, e);
		}
	}

	// ---------------------------------------------------------------- symmetric

	/**
	 * HKDF-SHA512 expanding to a 32-byte AES key.
	 *
	 * @param ikm input keying material
	 * @param salt salt
	 * @param info context info
	 * @return a 32-byte key
	 */
	public static byte[] hkdf(byte[] ikm, byte[] salt, byte[] info) {
		HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA512Digest());
		hkdf.init(new HKDFParameters(ikm, salt, info));
		byte[] out = new byte[AES_KEY_LENGTH];
		hkdf.generateBytes(out, 0, out.length);
		return out;
	}

	/**
	 * RFC 3394 wraps a 32-byte data key under a 32-byte KEK.
	 *
	 * @param kek key-encryption key
	 * @param dek data-encryption key
	 * @return the 40-byte wrapped key
	 */
	public static byte[] wrap(byte[] kek, byte[] dek) {
		requireLength(kek, AES_KEY_LENGTH, CRYPTO_FAILURE);
		requireLength(dek, AES_KEY_LENGTH, INVALID_REQUEST);
		RFC3394WrapEngine engine = new RFC3394WrapEngine(AESEngine.newInstance());
		engine.init(true, new KeyParameter(kek));
		return engine.wrap(dek, 0, dek.length);
	}

	/**
	 * RFC 3394 unwraps a 40-byte wrapped data key.
	 *
	 * @param kek key-encryption key
	 * @param wrapped wrapped data key
	 * @return the 32-byte data key
	 * @throws PqcException if unwrapping fails
	 */
	public static byte[] unwrap(byte[] kek, byte[] wrapped) {
		requireLength(wrapped, WRAPPED_KEY_LENGTH, DECRYPT_FAILED);
		RFC3394WrapEngine engine = new RFC3394WrapEngine(AESEngine.newInstance());
		engine.init(false, new KeyParameter(kek));
		try {
			return engine.unwrap(wrapped, 0, wrapped.length);
		} catch (InvalidCipherTextException e) {
			throw new PqcException(DECRYPT_FAILED);
		}
	}

	/**
	 * @return a fresh 32-byte AES key
	 */
	public static byte[] newKey() {
		return random(RANDOM, AES_KEY_LENGTH);
	}

	/**
	 * @return a fresh 12-byte AES-GCM nonce
	 */
	public static byte[] newNonce() {
		return random(RANDOM, NONCE_LENGTH);
	}

	/**
	 * AES-256-GCM encrypts {@code plaintext}.
	 *
	 * @param key 32-byte AES key
	 * @param nonce 12-byte nonce
	 * @param aad additional authenticated data, or {@code null}
	 * @param plaintext data to encrypt
	 * @return ciphertext concatenated with the 16-byte tag
	 * @throws PqcException if encryption fails
	 */
	public static byte[] gcmEncrypt(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext) {
		try {
			return gcm(Cipher.ENCRYPT_MODE, key, nonce, aad).doFinal(plaintext);
		} catch (GeneralSecurityException e) {
			throw new PqcException(CRYPTO_FAILURE, e);
		}
	}

	/**
	 * AES-256-GCM decrypts a slice of {@code ciphertext}.
	 *
	 * @param key 32-byte AES key
	 * @param nonce nonce
	 * @param aad additional authenticated data, or {@code null}
	 * @param ciphertext buffer holding ciphertext and tag
	 * @param offset start of the ciphertext-plus-tag slice
	 * @param length length of the slice
	 * @return the plaintext
	 * @throws PqcException if authentication fails
	 */
	public static byte[] gcmDecrypt(byte[] key, byte[] nonce, byte[] aad, byte[] ciphertext, int offset, int length) {
		requireLength(key, AES_KEY_LENGTH, DECRYPT_FAILED);
		if (nonce.length == 0 || length < TAG_LENGTH) {
			throw new PqcException(DECRYPT_FAILED);
		}
		try {
			return gcm(Cipher.DECRYPT_MODE, key, nonce, aad).doFinal(ciphertext, offset, length);
		} catch (GeneralSecurityException | RuntimeException e) {
			throw new PqcException(DECRYPT_FAILED);
		}
	}

	/**
	 * Initialises an AES-256-GCM cipher in the given mode.
	 *
	 * @param mode {@link Cipher#ENCRYPT_MODE} or {@link Cipher#DECRYPT_MODE}
	 * @param key 32-byte AES key
	 * @param nonce nonce
	 * @param aad additional authenticated data, or {@code null}
	 * @return the initialised cipher
	 * @throws GeneralSecurityException if the JCE provider rejects the parameters
	 */
	private static Cipher gcm(int mode, byte[] key, byte[] nonce, byte[] aad) throws GeneralSecurityException {
		requireLength(key, AES_KEY_LENGTH, CRYPTO_FAILURE);
		Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding", "SunJCE");
		cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_LENGTH * 8, nonce));
		if (aad != null && aad.length > 0) {
			cipher.updateAAD(aad);
		}
		return cipher;
	}
}
