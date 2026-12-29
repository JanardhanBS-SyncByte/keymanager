package io.mosip.kernel.keymanagerservice.pqc;

import java.util.ArrayList;
import java.util.List;
import lombok.Data;

/**
 * Bound from {@code mosip.kernel.keymanager.pqc.*}.
 * Role lists that are empty deny every caller of the corresponding endpoints.
 */
@Data
public class PqcProperties {
	/** Master switch. The subsystem is inactive unless this is {@code true}. */
	private boolean enabled;
	/** {@code WRAPPED} or {@code TOKEN}. */
	private String backend = "WRAPPED";
	/** TokenKeyStore implementation with a public no-arg constructor; alternatively expose one as a bean. */
	private String tokenKeystoreClass;
	/** Alias of an existing AES-256 key in the keystore/HSM. */
	private String wrappingKeyAlias;
	/** Default suite for new encryption keys. */
	private String encryptionSuite = "MLKEM1024-ECDH-P384-SHA3-256";
	/** Default suite for new signature keys. */
	private String signatureSuite = "ML-DSA-87";
	/** Minimum NIST category for creating and using keys for new encryptions and signatures. */
	private int minCategory = 5;
	/** When {@code true}, new encryption keys must be hybrid. */
	private boolean requireHybrid = true;
	/** Suites that may no longer be used at all. */
	private List<String> disabledSuites = new ArrayList<>();
	/** When {@code false}, RSA envelopes cannot be migrated. */
	private boolean allowLegacyMigration = true;
	/** Days after expiry that signatures still verify. A negative value means without limit. */
	private int verifyGraceDays = 0;
	/** Kept below Jackson's default limit of 20M characters per JSON string once base64-encoded. */
	private int maxPayloadBytes = 14 * 1024 * 1024;
	/** Maximum items accepted by one migrate call. */
	private int maxBatchSize = 500;

	/** Roles allowed to manage keys. */
	private List<String> adminRoles = new ArrayList<>(List.of("GLOBAL_ADMIN"));
	/** Roles allowed to encrypt. */
	private List<String> encryptRoles = new ArrayList<>();
	/** Roles allowed to decrypt. */
	private List<String> decryptRoles = new ArrayList<>();
	/** Roles allowed to sign. */
	private List<String> signRoles = new ArrayList<>();
	/** Roles allowed to read public keys and verify signatures. */
	private List<String> readRoles = new ArrayList<>();
	/** Roles allowed to migrate legacy envelopes. */
	private List<String> migrateRoles = new ArrayList<>();
}
