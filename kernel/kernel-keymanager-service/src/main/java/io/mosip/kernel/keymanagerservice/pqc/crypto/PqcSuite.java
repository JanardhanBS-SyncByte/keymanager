package io.mosip.kernel.keymanagerservice.pqc.crypto;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

/**
 * Registry of supported algorithm suites. Wire identifiers are permanent and must never be reused.
 * Composite KEM names and combiner labels follow draft-ietf-lamps-pq-composite-kem-24.
 */
public enum PqcSuite {

	/** Hybrid ML-KEM-1024 with ECDH P-384, NIST category 5. Default encryption suite. */
	MLKEM1024_ECDH_P384(0x0101, "MLKEM1024-ECDH-P384-SHA3-256", 5, Kem.MLKEM_1024, Ecdh.P384, "MLKEM1024-P384"),
	/** Hybrid ML-KEM-1024 with ECDH P-521, NIST category 5. */
	MLKEM1024_ECDH_P521(0x0102, "MLKEM1024-ECDH-P521-SHA3-256", 5, Kem.MLKEM_1024, Ecdh.P521, "MLKEM1024-P521"),
	/** Hybrid ML-KEM-1024 with X448, NIST category 5. */
	MLKEM1024_X448(0x0103, "MLKEM1024-X448-SHA3-256", 5, Kem.MLKEM_1024, Ecdh.X448, "MLKEM1024-X448"),
	/** Hybrid ML-KEM-768 with X25519, NIST category 3. Label is the six-byte draft value. */
	MLKEM768_X25519(0x0104, "MLKEM768-X25519-SHA3-256", 3, Kem.MLKEM_768, Ecdh.X25519,
			HexFormat.of().parseHex("5c2e2f2f5e5c")),
	/** Hybrid ML-KEM-768 with ECDH P-384, NIST category 3. */
	MLKEM768_ECDH_P384(0x0105, "MLKEM768-ECDH-P384-SHA3-256", 3, Kem.MLKEM_768, Ecdh.P384, "MLKEM768-P384"),
	/** Pure ML-KEM-1024, NIST category 5. Disallowed while hybrid encryption is required. */
	MLKEM_1024(0x0110, "ML-KEM-1024", 5, Kem.MLKEM_1024, null, new byte[0]),
	/** Pure ML-KEM-768, NIST category 3. */
	MLKEM_768(0x0111, "ML-KEM-768", 3, Kem.MLKEM_768, null, new byte[0]),

	/** Pure ML-DSA-87, NIST category 5. Default signature suite. COSE algorithm -50. */
	MLDSA_87(0x0201, "ML-DSA-87", 5, 2592, 4627, -50),
	/** Pure ML-DSA-65, NIST category 3. COSE algorithm -49. */
	MLDSA_65(0x0202, "ML-DSA-65", 3, 1952, 3309, -49);

	/** Whether a suite encrypts or signs. */
	public enum Usage {
		/** Key encapsulation and envelope encryption. */
		ENCRYPT,
		/** Digital signatures. */
		SIGN
	}

	/** ML-KEM parameter set. */
	public enum Kem {
		/** ML-KEM-768. */
		MLKEM_768("ML-KEM-768", 1184, 1088),
		/** ML-KEM-1024. */
		MLKEM_1024("ML-KEM-1024", 1568, 1568);

		/** JCA algorithm name. */
		public final String jcaName;
		/** Encapsulation-key length in bytes. */
		public final int publicKeyLength;
		/** Ciphertext length in bytes. */
		public final int ciphertextLength;

		/**
		 * @param jcaName JCA name
		 * @param publicKeyLength public-key length
		 * @param ciphertextLength ciphertext length
		 */
		Kem(String jcaName, int publicKeyLength, int ciphertextLength) {
			this.jcaName = jcaName;
			this.publicKeyLength = publicKeyLength;
			this.ciphertextLength = ciphertextLength;
		}
	}

	/** Traditional ECDH component of a hybrid suite. */
	public enum Ecdh {
		/** NIST P-384, uncompressed point. */
		P384("secp384r1", 48, 97),
		/** NIST P-521, uncompressed point. */
		P521("secp521r1", 66, 133),
		/** X25519. */
		X25519("X25519", 32, 32),
		/** X448. */
		X448("X448", 56, 56);

		/** Curve or algorithm name. */
		public final String curve;
		/** Shared-secret and private-scalar length. */
		public final int secretLength;
		/** Public-key length. */
		public final int publicKeyLength;

		/**
		 * @param curve curve name
		 * @param secretLength secret length
		 * @param publicKeyLength public-key length
		 */
		Ecdh(String curve, int secretLength, int publicKeyLength) {
			this.curve = curve;
			this.secretLength = secretLength;
			this.publicKeyLength = publicKeyLength;
		}

		/**
		 * @return {@code true} for P-384 and P-521
		 */
		public boolean isNist() {
			return this == P384 || this == P521;
		}
	}

	/** Permanent 16-bit wire identifier. */
	private final int id;
	/** Canonical suite name used in APIs, JWS {@code alg}, and JWKs. */
	private final String suiteName;
	/** NIST security category. */
	private final int category;
	/** Encrypt or sign. */
	private final Usage usage;
	/** ML-KEM component, or {@code null} for signatures. */
	private final Kem kem;
	/** Traditional component, or {@code null} for a pure suite. */
	private final Ecdh ecdh;
	/** Composite combiner label. */
	private final byte[] label;
	/** Combined public-key length. */
	private final int publicKeyLength;
	/** Combined ciphertext or signature length. */
	private final int outputLength;
	/** COSE algorithm identifier, or 0 for encryption suites. */
	private final int coseId;

	/**
	 * Builds an encryption suite whose combiner label is ASCII text.
	 *
	 * @param id wire identifier
	 * @param name suite name
	 * @param category NIST category
	 * @param kem ML-KEM parameters
	 * @param ecdh traditional component, or {@code null}
	 * @param label ASCII combiner label
	 */
	PqcSuite(int id, String name, int category, Kem kem, Ecdh ecdh, String label) {
		this(id, name, category, kem, ecdh, label.getBytes(StandardCharsets.US_ASCII));
	}

	/**
	 * Builds an encryption suite.
	 *
	 * @param id wire identifier
	 * @param name suite name
	 * @param category NIST category
	 * @param kem ML-KEM parameters
	 * @param ecdh traditional component, or {@code null}
	 * @param label combiner label bytes
	 */
	PqcSuite(int id, String name, int category, Kem kem, Ecdh ecdh, byte[] label) {
		this.id = id;
		this.suiteName = name;
		this.category = category;
		this.usage = Usage.ENCRYPT;
		this.kem = kem;
		this.ecdh = ecdh;
		this.label = label;
		int extra = ecdh == null ? 0 : ecdh.publicKeyLength;
		this.publicKeyLength = kem.publicKeyLength + extra;
		this.outputLength = kem.ciphertextLength + extra;
		this.coseId = 0;
	}

	/**
	 * Builds a signature suite.
	 *
	 * @param id wire identifier
	 * @param name suite name
	 * @param category NIST category
	 * @param publicKeyLength public-key length
	 * @param signatureLength signature length
	 * @param coseId COSE algorithm identifier
	 */
	PqcSuite(int id, String name, int category, int publicKeyLength, int signatureLength, int coseId) {
		this.id = id;
		this.suiteName = name;
		this.category = category;
		this.usage = Usage.SIGN;
		this.kem = null;
		this.ecdh = null;
		this.label = new byte[0];
		this.publicKeyLength = publicKeyLength;
		this.outputLength = signatureLength;
		this.coseId = coseId;
	}

	/**
	 * Looks up a suite by wire identifier.
	 *
	 * @param id 16-bit identifier
	 * @return the suite
	 * @throws PqcException if {@code id} is unknown
	 */
	public static PqcSuite fromId(int id) {
		for (PqcSuite suite : values()) {
			if (suite.id == id) {
				return suite;
			}
		}
		throw new PqcException(PqcException.Code.UNSUPPORTED_SUITE);
	}

	/**
	 * Looks up a suite by canonical name.
	 *
	 * @param name suite name
	 * @return the suite
	 * @throws PqcException if {@code name} is unknown
	 */
	public static PqcSuite fromName(String name) {
		for (PqcSuite suite : values()) {
			if (suite.suiteName.equals(name)) {
				return suite;
			}
		}
		throw new PqcException(PqcException.Code.UNSUPPORTED_SUITE);
	}

	/**
	 * Looks up a signature suite by COSE algorithm identifier.
	 *
	 * @param coseId COSE algorithm
	 * @return the suite
	 * @throws PqcException if {@code coseId} is unknown
	 */
	public static PqcSuite fromCoseId(long coseId) {
		for (PqcSuite suite : values()) {
			if (suite.usage == Usage.SIGN && suite.coseId == coseId) {
				return suite;
			}
		}
		throw new PqcException(PqcException.Code.UNSUPPORTED_SUITE);
	}

	/**
	 * Requires this suite to match {@code expected}.
	 *
	 * @param expected required usage
	 * @return this suite
	 * @throws PqcException if the usage does not match
	 */
	public PqcSuite require(Usage expected) {
		if (usage != expected) {
			throw new PqcException(PqcException.Code.UNSUPPORTED_SUITE, suiteName + " cannot be used for " + expected);
		}
		return this;
	}

	/** @return the wire identifier */
	public int id() { return id; }
	/** @return the canonical suite name */
	public String suiteName() { return suiteName; }
	/** @return the NIST category */
	public int category() { return category; }
	/** @return encrypt or sign */
	public Usage usage() { return usage; }
	/** @return the ML-KEM component, or {@code null} */
	public Kem kem() { return kem; }
	/** @return the traditional component, or {@code null} for a pure suite */
	public Ecdh ecdh() { return ecdh; }
	/** @return {@code true} when a traditional component is present */
	public boolean isHybrid() { return ecdh != null; }
	/** @return the combiner label */
	byte[] label() { return label; }
	/** @return the public-key length */
	public int publicKeyLength() { return publicKeyLength; }
	/** @return the KEM ciphertext length or the signature length */
	public int outputLength() { return outputLength; }
	/** @return the COSE algorithm identifier */
	public int coseId() { return coseId; }
}
