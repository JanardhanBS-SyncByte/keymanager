package io.mosip.kernel.keymanagerservice.pqc.crypto;

import static io.mosip.kernel.keymanagerservice.pqc.crypto.Bytes.*;
import static io.mosip.kernel.keymanagerservice.pqc.crypto.PqcException.Code.*;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.UUID;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;

/**
 * Keeps private keys inside a token reached through a JCE provider (for example a vendor PKCS#11 provider).
 * Component operations run in the token. For hybrid suites the two component secrets are combined
 * in process memory, because current tokens have no composite combiner.
 */
public final class JceTokenBackend implements PqcKeyBackend {

	/** Backend identifier persisted with each token handle. */
	public static final String ID = "TOKEN";

	/** Token adapter that holds the private keys. */
	private final TokenKeyStore token;

	/**
	 * @param token token adapter
	 */
	public JceTokenBackend(TokenKeyStore token) {
		this.token = token;
	}

	/** {@inheritDoc} */
	@Override
	public String id() {
		return ID;
	}

	/**
	 * {@inheritDoc}
	 * On failure, any keys already created under the new alias are deleted.
	 */
	@Override
	public Generated generate(PqcSuite suite, byte[] context) {
		String alias = "mosip-pqc-" + UUID.randomUUID();
		byte[] handle = ascii(alias);
		try {
			String primary = suite.usage() == PqcSuite.Usage.SIGN ? suite.suiteName() : suite.kem().jcaName;
			KeyPair pair = token.generate(alias, token.algorithmName(primary));
			byte[] publicKey = Primitives.rawPublic(pair.getPublic().getEncoded());
			if (suite.isHybrid()) {
				KeyPair trad = token.generate(alias + "-ec", suite.ecdh().curve);
				publicKey = concat(publicKey, Primitives.rawPublic(trad.getPublic().getEncoded()));
			}
			if (publicKey.length != suite.publicKeyLength()) {
				throw new PqcException(CRYPTO_FAILURE);
			}
			Primitives.validatePublicKey(suite, publicKey);
			selfTest(suite, publicKey, handle, context);
			return new Generated(publicKey, handle);
		} catch (RuntimeException e) {
			try {
				destroy(handle);
			} catch (RuntimeException ignored) {
				e.addSuppressed(ignored);
			}
			throw e instanceof PqcException p ? p : new PqcException(CRYPTO_FAILURE, e);
		}
	}

	/**
	 * Confirms that a freshly generated token key can sign or decapsulate.
	 *
	 * @param suite algorithm suite
	 * @param publicKey public key returned by the token
	 * @param handle token alias bytes
	 * @param context bound metadata
	 * @throws PqcException if the self-test fails
	 */
	private void selfTest(PqcSuite suite, byte[] publicKey, byte[] handle, byte[] context) {
		if (suite.usage() == PqcSuite.Usage.SIGN) {
			byte[] m = ascii("MOSIP-PQC-SELFTEST");
			if (!Primitives.verify(suite, publicKey, m, sign(suite, publicKey, handle, context, m))) {
				throw new PqcException(CRYPTO_FAILURE);
			}
			return;
		}
		Primitives.Encapsulation enc = Primitives.encapsulate(suite, publicKey);
		byte[] again = decapsulate(suite, publicKey, handle, context, enc.ciphertext());
		try {
			if (!java.security.MessageDigest.isEqual(enc.secret(), again)) {
				throw new PqcException(CRYPTO_FAILURE);
			}
		} finally {
			wipe(enc.secret(), again);
		}
	}

	/**
	 * {@inheritDoc}
	 * Loads token keys before decapsulation so that a token outage is not reported as bad input.
	 */
	@Override
	public byte[] decapsulate(PqcSuite suite, byte[] publicKey, byte[] handle, byte[] context, byte[] ciphertext) {
		String alias = new String(handle, StandardCharsets.US_ASCII);
		Provider provider = token.provider();
		var kemKey = token.privateKey(alias); // load outside so that token outages are not reported as bad input
		var ecKey = suite.isHybrid() ? token.privateKey(alias + "-ec") : null;
		if (kemKey == null || (suite.isHybrid() && ecKey == null)) {
			throw new PqcException(CRYPTO_FAILURE);
		}
		return Primitives.decapsulate(suite, publicKey, ciphertext, new Primitives.Components() {
			/** {@inheritDoc} */
			@Override
			public byte[] mlkemDecapsulate(byte[] ct) {
				try {
					KEM kem = KEM.getInstance(token.algorithmName("ML-KEM"), provider);
					return kem.newDecapsulator(kemKey).decapsulate(ct).getEncoded();
				} catch (GeneralSecurityException e) {
					throw new PqcException(CRYPTO_FAILURE, e);
				}
			}

			/** {@inheritDoc} */
			@Override
			public byte[] ecdh(byte[] peer) {
				String alg = suite.ecdh().isNist() ? "ECDH" : suite.ecdh().curve;
				try {
					PublicKey peerKey = KeyFactory.getInstance(suite.ecdh().isNist() ? "EC" : alg, provider)
							.generatePublic(new X509EncodedKeySpec(Primitives.toSpki(Primitives.publicParams(suite.ecdh(), peer))));
					KeyAgreement agreement = KeyAgreement.getInstance(alg, provider);
					agreement.init(ecKey);
					agreement.doPhase(peerKey, true);
					return agreement.generateSecret();
				} catch (java.security.InvalidKeyException e) {
					throw new PqcException(DECRYPT_FAILED);
				} catch (GeneralSecurityException e) {
					throw new PqcException(CRYPTO_FAILURE, e);
				}
			}
		});
	}

	/** {@inheritDoc} */
	@Override
	public byte[] sign(PqcSuite suite, byte[] publicKey, byte[] handle, byte[] context, byte[] message) {
		suite.require(PqcSuite.Usage.SIGN);
		try {
			Signature signature = Signature.getInstance(token.algorithmName(suite.suiteName()), token.provider());
			signature.initSign(token.privateKey(new String(handle, StandardCharsets.US_ASCII)));
			signature.update(message);
			return requireLength(signature.sign(), suite.outputLength(), CRYPTO_FAILURE);
		} catch (GeneralSecurityException e) {
			throw new PqcException(CRYPTO_FAILURE, e);
		}
	}

	/**
	 * {@inheritDoc}
	 * Deletes both the primary alias and the hybrid {@code -ec} companion.
	 */
	@Override
	public void destroy(byte[] handle) {
		String alias = new String(handle, StandardCharsets.US_ASCII);
		token.delete(alias);
		token.delete(alias + "-ec");
	}
}
