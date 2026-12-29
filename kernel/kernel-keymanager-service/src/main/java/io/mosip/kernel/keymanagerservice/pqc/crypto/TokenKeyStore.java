package io.mosip.kernel.keymanagerservice.pqc.crypto;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.Provider;

/**
 * Adapter an HSM vendor integration implements to keep PQC private keys inside the token.
 * Generated private keys must be persistent and non-extractable.
 */
public interface TokenKeyStore {

	/**
	 * JCA provider that implements the KEM, KeyAgreement and Signature operations for these keys.
	 *
	 * @return the provider
	 */
	Provider provider();

	/**
	 * Generates a persistent key pair under {@code alias}.
	 *
	 * @param alias token alias
	 * @param algorithm for example {@code ML-KEM-1024}, {@code ML-DSA-87}, {@code secp384r1}, {@code X25519}
	 * @return the generated pair; the private key must be non-extractable
	 */
	KeyPair generate(String alias, String algorithm);

	/**
	 * Loads a previously generated private key.
	 *
	 * @param alias token alias
	 * @return the private key, or {@code null} if absent
	 */
	PrivateKey privateKey(String alias);

	/**
	 * Deletes a key. Missing aliases are ignored.
	 *
	 * @param alias token alias
	 */
	void delete(String alias);

	/**
	 * Maps a canonical algorithm name to the vendor's name.
	 *
	 * @param canonical canonical name
	 * @return the vendor name, defaulting to {@code canonical}
	 */
	default String algorithmName(String canonical) {
		return canonical;
	}
}
