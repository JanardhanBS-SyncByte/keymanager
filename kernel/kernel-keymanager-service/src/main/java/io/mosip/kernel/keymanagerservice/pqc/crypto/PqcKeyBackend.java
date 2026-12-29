package io.mosip.kernel.keymanagerservice.pqc.crypto;

/**
 * Custodian of post-quantum private keys. Implementations must generate fresh component keys for
 * every key and must never reuse a component key elsewhere.
 * <p>
 * {@code context} binds the private key to its metadata. Software-held keys must authenticate it.
 */
public interface PqcKeyBackend {

	/**
	 * Result of key generation.
	 *
	 * @param publicKey raw public key
	 * @param privateMaterial opaque bytes persisted alongside the public key
	 */
	record Generated(byte[] publicKey, byte[] privateMaterial) {
	}

	/**
	 * Stable identifier persisted with each key so that backends can coexist.
	 *
	 * @return backend identifier, for example {@code WRAPPED} or {@code TOKEN}
	 */
	String id();

	/**
	 * Generates a key pair for {@code suite}.
	 *
	 * @param suite algorithm suite
	 * @param context metadata bound to the private key
	 * @return public key and private material
	 */
	Generated generate(PqcSuite suite, byte[] context);

	/**
	 * Decapsulates a KEM ciphertext.
	 *
	 * @param suite algorithm suite
	 * @param publicKey raw public key
	 * @param privateMaterial material returned by {@link #generate}
	 * @param context metadata bound at generation
	 * @param ciphertext KEM ciphertext
	 * @return the 32-byte shared secret; the caller wipes it
	 */
	byte[] decapsulate(PqcSuite suite, byte[] publicKey, byte[] privateMaterial, byte[] context, byte[] ciphertext);

	/**
	 * Signs with pure ML-DSA and an empty context string.
	 *
	 * @param suite signature suite
	 * @param publicKey raw public key
	 * @param privateMaterial material returned by {@link #generate}
	 * @param context metadata bound at generation
	 * @param message message to sign
	 * @return the signature
	 */
	byte[] sign(PqcSuite suite, byte[] publicKey, byte[] privateMaterial, byte[] context, byte[] message);

	/**
	 * Irreversibly destroys any backend-resident private key.
	 *
	 * @param privateMaterial material returned by {@link #generate}
	 */
	void destroy(byte[] privateMaterial);
}
