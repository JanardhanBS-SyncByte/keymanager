package io.mosip.kernel.keymanagerservice.pqc;

import static io.mosip.kernel.keymanagerservice.pqc.crypto.Bytes.*;
import static io.mosip.kernel.keymanagerservice.pqc.crypto.PqcException.Code.*;

import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.function.UnaryOperator;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import io.micrometer.core.instrument.MeterRegistry;
import io.mosip.kernel.keymanagerservice.entity.KeyPolicy;
import io.mosip.kernel.keymanagerservice.pqc.PqcDtos.*;
import io.mosip.kernel.keymanagerservice.pqc.PqcKeyRecord.Status;
import io.mosip.kernel.keymanagerservice.pqc.crypto.*;
import io.mosip.kernel.keymanagerservice.pqc.crypto.PqcSuite.Usage;

/**
 * Post-quantum key lifecycle, envelope encryption, signatures, and legacy migration.
 * Policy is fail-closed: unknown suites, disabled suites, expired active keys, and
 * missing owner policy all reject the request.
 */
public class PqcService {

	/** Audit and diagnostic logger. Payloads are never written. */
	private static final Logger LOG = LoggerFactory.getLogger(PqcService.class);
	/** Allowed application and reference identifier pattern. */
	private static final Pattern ID = Pattern.compile("[A-Za-z0-9_.:@-]{1,128}");
	/** Maximum decoded AAD or legacy salt length. */
	private static final int MAX_AAD = 64 * 1024;

	/** Bound configuration. */
	private final PqcProperties props;
	/** Key persistence. */
	private final PqcKeyRepository repository;
	/** Policy and owner checks. */
	private final PqcAccessControl access;
	/** Optional legacy RSA bridge. */
	private final LegacyCrypto legacy;
	/** Backend used for newly generated keys. */
	private final PqcKeyBackend backend;
	/** Backends indexed by identifier so stored keys can be opened after a backend change. */
	private final Map<String, PqcKeyBackend> backends;
	/** Optional metrics registry. */
	private final MeterRegistry meters;
	/** Clock used for expiry. */
	private final Clock clock;
	/** Suites that cannot be used at all. */
	private final Set<PqcSuite> disabled = EnumSet.noneOf(PqcSuite.class);
	/** Default suite for new encryption keys. */
	private final PqcSuite defaultEncrypt;
	/** Default suite for new signature keys. */
	private final PqcSuite defaultSign;

	/**
	 * Validates configuration and selects the write backend.
	 *
	 * @param props bound properties
	 * @param repository key store
	 * @param access policy checks
	 * @param legacy optional legacy bridge
	 * @param available configured backends
	 * @param meters optional metrics
	 * @param clock time source
	 * @throws PqcException if configuration is incomplete or inconsistent
	 */
	PqcService(PqcProperties props, PqcKeyRepository repository, PqcAccessControl access, LegacyCrypto legacy,
			List<PqcKeyBackend> available, MeterRegistry meters, Clock clock) {
		this.props = props;
		this.repository = repository;
		this.access = access;
		this.legacy = legacy;
		this.meters = meters;
		this.clock = clock;
		this.backends = new HashMap<>();
		available.forEach(b -> backends.put(b.id(), b));
		this.backend = backends.get(props.getBackend());
		if (backend == null) {
			throw new PqcException(CONFIG_ERROR, "backend " + props.getBackend() + " is not configured");
		}
		if (props.getMinCategory() < 3 || props.getMinCategory() > 5) {
			throw new PqcException(CONFIG_ERROR, "min-category must be between 3 and 5");
		}
		if (props.getMaxPayloadBytes() <= 0 || props.getMaxPayloadBytes() > (1 << 30) || props.getMaxBatchSize() <= 0) {
			throw new PqcException(CONFIG_ERROR, "invalid payload or batch limit");
		}
		props.getDisabledSuites().forEach(s -> disabled.add(PqcSuite.fromName(s.trim())));
		defaultEncrypt = forWrite(PqcSuite.fromName(props.getEncryptionSuite()), Usage.ENCRYPT);
		defaultSign = forWrite(PqcSuite.fromName(props.getSignatureSuite()), Usage.SIGN);
	}

	// ---------------------------------------------------------------- policy

	/**
	 * Accepts a suite for decrypt or verify.
	 *
	 * @param suite candidate suite
	 * @param usage required usage
	 * @return {@code suite}
	 * @throws PqcException if the suite is the wrong usage or disabled
	 */
	private PqcSuite forRead(PqcSuite suite, Usage usage) {
		suite.require(usage);
		if (disabled.contains(suite)) {
			throw new PqcException(UNSUPPORTED_SUITE);
		}
		return suite;
	}

	/**
	 * Accepts a suite for encrypt or sign. Enforces category and hybrid policy.
	 *
	 * @param suite candidate suite
	 * @param usage required usage
	 * @return {@code suite}
	 * @throws PqcException if the suite is below policy
	 */
	private PqcSuite forWrite(PqcSuite suite, Usage usage) {
		forRead(suite, usage);
		if (suite.category() < props.getMinCategory()
				|| (usage == Usage.ENCRYPT && props.isRequireHybrid() && !suite.isHybrid())) {
			throw new PqcException(UNSUPPORTED_SUITE, suite.suiteName() + " is below the configured policy");
		}
		return suite;
	}

	/**
	 * Increments the operation counter when a metrics registry is present.
	 *
	 * @param operation operation name
	 * @param suite suite name
	 */
	private void count(String operation, String suite) {
		if (meters != null) {
			meters.counter("mosip.keymanager.pqc.operations", "operation", operation, "suite", suite).increment();
		}
	}

	/**
	 * Requires {@code value} to be non-null.
	 *
	 * @param value candidate
	 * @param name field name used in the error
	 * @param <T> value type
	 * @return {@code value}
	 * @throws PqcException if {@code value} is {@code null}
	 */
	private static <T> T present(T value, String name) {
		if (value == null) {
			throw new PqcException(INVALID_REQUEST, name + " is required");
		}
		return value;
	}

	/**
	 * Validates application and reference identifiers. The {@code ROOT} application is rejected.
	 *
	 * @param app application identifier
	 * @param ref reference identifier
	 * @throws PqcException if either identifier is invalid
	 */
	private static void ids(String app, String ref) {
		if (app == null || app.length() > 36 || !ID.matcher(app).matches() || ref == null || !ID.matcher(ref).matches()
				|| "ROOT".equalsIgnoreCase(app)) {
			throw new PqcException(INVALID_REQUEST, "invalid applicationId or referenceId");
		}
	}

	/**
	 * Rejects empty data and encodings that would decode beyond the payload limit.
	 *
	 * @param data encoded payload
	 * @throws PqcException if the size is invalid
	 */
	private void limit(String data) {
		if (present(data, "data").isEmpty() || data.length() > ((long) props.getMaxPayloadBytes() * 4 / 3) + 16384) {
			throw new PqcException(INVALID_REQUEST, "invalid data size");
		}
	}

	/**
	 * Decodes a payload and wipes it if it exceeds the configured size.
	 *
	 * @param data encoded payload
	 * @return decoded bytes
	 * @throws PqcException if the payload is too large or not canonical base64url
	 */
	private byte[] payload(String data) {
		limit(data);
		byte[] bytes = unb64(data, INVALID_REQUEST);
		if (bytes.length > props.getMaxPayloadBytes()) {
			wipe(bytes);
			throw new PqcException(INVALID_REQUEST, "invalid data size");
		}
		return bytes;
	}

	/**
	 * Decodes optional AAD. Empty or missing values become an empty array.
	 *
	 * @param data encoded AAD
	 * @return decoded AAD
	 * @throws PqcException if the AAD is too large or not canonical base64url
	 */
	private static byte[] optional(String data) {
		if (data == null || data.isEmpty()) {
			return new byte[0];
		}
		if (data.length() > (MAX_AAD * 4 + 2) / 3) {
			throw new PqcException(INVALID_REQUEST, "aad too large");
		}
		return unb64(data, INVALID_REQUEST);
	}

	/**
	 * Decodes a 32-byte key identifier.
	 *
	 * @param s encoded identifier
	 * @return the identifier
	 * @throws PqcException if the identifier is malformed
	 */
	private static byte[] keyId(String s) {
		return requireLength(unb64(s, INVALID_REQUEST), Envelope.KEY_ID_LENGTH, INVALID_REQUEST);
	}

	/**
	 * Parses {@code ENCRYPT} or {@code SIGN}.
	 *
	 * @param s usage name
	 * @return the usage
	 * @throws PqcException if the name is not a supported usage
	 */
	private static Usage usage(String s) {
		return switch (present(s, "usage")) {
			case "ENCRYPT" -> Usage.ENCRYPT;
			case "SIGN" -> Usage.SIGN;
			default -> throw new PqcException(INVALID_REQUEST, "usage must be ENCRYPT or SIGN");
		};
	}

	// ---------------------------------------------------------------- lifecycle

	/**
	 * Creates an active key. When {@code rotate} is {@code true}, the previous active key is retired.
	 *
	 * @param req owner, usage, and optional suite
	 * @param rotate {@code true} to replace an existing active key
	 * @return public metadata of the new key
	 */
	public KeyInfo generate(KeyRequest req, boolean rotate) {
		present(req, "request");
		ids(req.applicationId(), req.referenceId());
		Usage usage = usage(req.usage());
		String user = access.user();
		KeyPolicy policy = access.policy(req.applicationId());
		PqcKeyRecord previous = repository.active(req.applicationId(), req.referenceId(), usage).orElse(null);
		if (rotate != (previous != null)) {
			throw new PqcException(INVALID_STATE, rotate ? "no active key to rotate" : "an active key already exists");
		}
		PqcSuite suite = req.suite() == null ? (usage == Usage.ENCRYPT ? defaultEncrypt : defaultSign)
				: forWrite(PqcSuite.fromName(req.suite()), usage);
		int days = policy.getValidityInDays();
		if (days <= 0) {
			throw new PqcException(CONFIG_ERROR, "key policy has no validity");
		}
		PqcKeyBackend.Generated generated = backend.generate(suite,
				PqcKeyRecord.context(req.applicationId(), req.referenceId(), suite));
		Instant now = clock.instant();
		PqcKeyRecord key = new PqcKeyRecord(
				PqcKeyRecord.idFor(req.applicationId(), req.referenceId(), suite, generated.publicKey()),
				req.applicationId(), req.referenceId(), suite, backend.id(), Status.ACTIVE,
				generated.publicKey(), generated.privateMaterial(), now, now.plus(Duration.ofDays(days)));
		boolean stored = false;
		try {
			stored = repository.activate(key, previous, user);
		} finally {
			if (!stored) {
				backend.destroy(key.material());
			}
		}
		if (!stored) {
			throw new PqcException(INVALID_STATE, "concurrent key change");
		}
		audit(rotate ? "rotate" : "generate", key, user);
		return info(key);
	}

	/**
	 * Returns the active public key for an owner and usage.
	 *
	 * @param req owner and usage
	 * @return public metadata
	 */
	public KeyInfo publicKey(KeyRequest req) {
		present(req, "request");
		ids(req.applicationId(), req.referenceId());
		return info(activeKey(req.applicationId(), req.referenceId(), usage(req.usage())));
	}

	/**
	 * Lists every key for an owner.
	 *
	 * @param req owner request
	 * @return key metadata, newest first
	 */
	public List<KeyInfo> list(KeyRequest req) {
		present(req, "request");
		ids(req.applicationId(), req.referenceId());
		return repository.list(req.applicationId(), req.referenceId()).stream().map(PqcService::info).toList();
	}

	/**
	 * Returns verifiable signing keys as AKP JWKs.
	 *
	 * @param req owner request
	 * @return JWKS
	 */
	public Jwks jwks(KeyRequest req) {
		present(req, "request");
		ids(req.applicationId(), req.referenceId());
		return new Jwks(repository.list(req.applicationId(), req.referenceId()).stream()
				.filter(k -> k.suite().usage() == Usage.SIGN && verifiable(k))
				.map(k -> SignedObjects.jwk(k.suite(), k.keyId(), k.publicKey())).toList());
	}

	/**
	 * Retires an active key.
	 *
	 * @param req key identifier
	 * @return updated metadata
	 */
	public KeyInfo retire(KeyIdRequest req) {
		PqcKeyRecord key = owned(req);
		if (key.status() != Status.ACTIVE) {
			throw new PqcException(INVALID_STATE);
		}
		return move(key, Status.RETIRED, "retire");
	}

	/**
	 * Revokes an active or retired key.
	 *
	 * @param req key identifier
	 * @return updated metadata
	 */
	public KeyInfo revoke(KeyIdRequest req) {
		PqcKeyRecord key = owned(req);
		if (!key.usableForRead()) {
			throw new PqcException(INVALID_STATE);
		}
		return move(key, Status.REVOKED, "revoke");
	}

	/**
	 * Erases private material. Only retired or revoked keys qualify, so that destruction is deliberate.
	 *
	 * @param req key identifier
	 * @return updated metadata
	 */
	public KeyInfo destroy(KeyIdRequest req) {
		PqcKeyRecord key = owned(req);
		if (key.status() != Status.RETIRED && key.status() != Status.REVOKED) {
			throw new PqcException(INVALID_STATE, "retire or revoke the key first");
		}
		String user = access.user();
		backendOf(key).destroy(key.material());
		if (!repository.transition(key, Status.DESTROYED, user, false)) {
			throw new PqcException(INVALID_STATE);
		}
		audit("destroy", key, user);
		return info(repository.find(key.keyId()).orElseThrow());
	}

	/**
	 * Re-seals stored private keys under the currently configured wrapping key.
	 *
	 * @param req owner request
	 * @return number of keys rewritten
	 */
	public int rewrapStoredKeys(KeyRequest req) {
		present(req, "request");
		ids(req.applicationId(), req.referenceId());
		String user = access.user();
		if (!(backends.get(KeystoreWrappedBackend.ID) instanceof KeystoreWrappedBackend wrapped)) {
			throw new PqcException(CONFIG_ERROR, "wrapped backend is not configured");
		}
		int done = 0;
		for (PqcKeyRecord key : repository.list(req.applicationId(), req.referenceId())) {
			if (KeystoreWrappedBackend.ID.equals(key.backend()) && key.material() != null) {
				byte[] material = wrapped.rewrap(key.material(), key.publicKey(), key.context());
				if (repository.replaceMaterial(key, material, user)) {
					audit("rewrap-stored-key", key, user);
					done++;
				}
			}
		}
		return done;
	}

	/**
	 * Applies a lifecycle transition and records an audit event.
	 *
	 * @param key current record
	 * @param next target state
	 * @param op audit operation name
	 * @return updated metadata
	 */
	private KeyInfo move(PqcKeyRecord key, Status next, String op) {
		String user = access.user();
		if (!repository.transition(key, next, user, true)) {
			throw new PqcException(INVALID_STATE);
		}
		audit(op, key, user);
		return info(repository.find(key.keyId()).orElseThrow());
	}

	/**
	 * Loads a key that belongs to the requested owner.
	 *
	 * @param req key identifier request
	 * @return the record
	 * @throws PqcException if the key is missing or belongs to another owner
	 */
	private PqcKeyRecord owned(KeyIdRequest req) {
		present(req, "request");
		ids(req.applicationId(), req.referenceId());
		return lookup(req.applicationId(), req.referenceId(), keyId(req.keyId()))
				.orElseThrow(() -> new PqcException(KEY_NOT_FOUND));
	}

	/**
	 * Writes an audit log line and increments the operation counter. Never logs key material.
	 *
	 * @param op operation name
	 * @param key affected key
	 * @param user authenticated user
	 */
	private void audit(String op, PqcKeyRecord key, String user) {
		count(op, key.suite().suiteName());
		LOG.info("PQC audit op={} keyId={} app={} ref={} suite={} backend={} user={}", op, b64(key.keyId()),
				key.applicationId(), key.referenceId(), key.suite().suiteName(), key.backend(), user);
	}

	/**
	 * Converts a record to public metadata.
	 *
	 * @param k stored key
	 * @return public metadata
	 */
	private static KeyInfo info(PqcKeyRecord k) {
		return new KeyInfo(b64(k.keyId()), k.applicationId(), k.referenceId(), k.suite().suiteName(),
				k.suite().usage().name(), k.backend(), k.status().name(), b64(k.publicKey()),
				k.created().toString(), k.expires().toString());
	}

	/**
	 * Resolves the backend that holds {@code key}.
	 *
	 * @param key stored key
	 * @return the backend
	 * @throws PqcException if that backend is not currently configured
	 */
	private PqcKeyBackend backendOf(PqcKeyRecord key) {
		PqcKeyBackend b = backends.get(key.backend());
		if (b == null) {
			throw new PqcException(CONFIG_ERROR, "backend for this key is not available");
		}
		return b;
	}

	/**
	 * Finds a key only when it belongs to {@code app}/{@code ref}.
	 *
	 * @param app application identifier
	 * @param ref reference identifier
	 * @param id 32-byte key identifier
	 * @return the matching record
	 */
	private Optional<PqcKeyRecord> lookup(String app, String ref, byte[] id) {
		return repository.find(id).filter(k -> k.applicationId().equals(app) && k.referenceId().equals(ref));
	}

	/**
	 * Loads the unexpired active key and requires it to still meet write policy.
	 *
	 * @param app application identifier
	 * @param ref reference identifier
	 * @param usage ENCRYPT or SIGN
	 * @return the active key
	 */
	private PqcKeyRecord activeKey(String app, String ref, Usage usage) {
		access.policy(app);
		PqcKeyRecord key = repository.active(app, ref, usage).orElseThrow(() -> new PqcException(KEY_NOT_FOUND));
		if (key.status() != Status.ACTIVE || !clock.instant().isBefore(key.expires())) {
			throw new PqcException(KEY_NOT_FOUND, "active key has expired");
		}
		forWrite(key.suite(), usage);
		return key;
	}

	// ---------------------------------------------------------------- encryption

	/**
	 * Encrypts under the active encryption key.
	 *
	 * @param req plaintext request
	 * @return the envelope
	 */
	public CryptoResponse encrypt(CryptoRequest req) {
		present(req, "request");
		ids(req.applicationId(), req.referenceId());
		if (req.legacySalt() != null) {
			throw new PqcException(INVALID_REQUEST, "legacySalt is not allowed for encryption");
		}
		byte[] data = payload(req.data());
		byte[] aad = optional(req.aad());
		PqcKeyRecord key = activeKey(req.applicationId(), req.referenceId(), Usage.ENCRYPT);
		try {
			count("encrypt", key.suite().suiteName());
			return new CryptoResponse(b64(key.keyId()), key.suite().suiteName(),
					b64(Envelope.encrypt(key.suite(), key.keyId(), key.publicKey(), data, aad)));
		} finally {
			wipe(data);
		}
	}

	/**
	 * Decrypts an envelope owned by the caller.
	 *
	 * @param req envelope request
	 * @return the plaintext
	 */
	public CryptoResponse decrypt(CryptoRequest req) {
		present(req, "request");
		ids(req.applicationId(), req.referenceId());
		access.requireOwner(req.applicationId());
		limit(req.data());
		byte[] data = unb64(req.data(), DECRYPT_FAILED);
		Opened opened = open(req.applicationId(), req.referenceId(), data, req.aad(), req.legacySalt());
		try {
			count("decrypt", opened.suite().suiteName());
			return new CryptoResponse(b64(opened.keyId()), opened.suite().suiteName(), b64(opened.plaintext()));
		} finally {
			wipe(opened.plaintext());
		}
	}

	/**
	 * Result of opening an envelope.
	 *
	 * @param keyId verifying key identifier
	 * @param suite suite that protected the data
	 * @param header parsed header
	 * @param plaintext recovered plaintext
	 */
	private record Opened(byte[] keyId, PqcSuite suite, Envelope.Header header, byte[] plaintext) {
	}

	/**
	 * Recovers the data key for {@code header}.
	 *
	 * @param app application identifier
	 * @param ref reference identifier
	 * @param header parsed header
	 * @return the 32-byte data key; the caller wipes it
	 */
	private byte[] unwrap(String app, String ref, Envelope.Header header) {
		PqcKeyRecord key = lookup(app, ref, header.keyId()).orElseThrow(() -> new PqcException(DECRYPT_FAILED));
		if (!key.usableForRead() || key.suite() != header.suite() || key.material() == null) {
			throw new PqcException(DECRYPT_FAILED);
		}
		forRead(key.suite(), Usage.ENCRYPT);
		PqcKeyBackend b = backendOf(key);
		return Envelope.unwrapKey(header, ct -> b.decapsulate(key.suite(), key.publicKey(), key.material(), key.context(), ct));
	}

	/**
	 * Opens a complete envelope.
	 *
	 * @param app application identifier
	 * @param ref reference identifier
	 * @param data envelope bytes
	 * @param aad optional AAD
	 * @param salt optional legacy IV
	 * @return the opened result
	 */
	private Opened open(String app, String ref, byte[] data, String aad, String salt) {
		Envelope.Header header = Envelope.parse(data);
		byte[] aadBytes = header.format() == Envelope.Format.NATIVE ? optional(aad) : legacyBytes(aad);
		byte[] iv = legacyBytes(salt);
		byte[] dek = unwrap(app, ref, header);
		try {
			return new Opened(header.keyId(), header.suite(), header,
					Envelope.openBody(header, dek, data, header.length(), aadBytes, iv));
		} finally {
			wipe(dek);
		}
	}

	/**
	 * Decodes optional legacy AAD or salt. Blank values become an empty array.
	 *
	 * @param s encoded value
	 * @return decoded bytes
	 * @throws PqcException if the value is too large or not valid base64
	 */
	private static byte[] legacyBytes(String s) {
		if (s == null || s.isBlank()) {
			return new byte[0];
		}
		if (s.length() > MAX_AAD * 2) {
			throw new PqcException(INVALID_REQUEST, "aad or salt too large");
		}
		byte[] bytes = LegacyCrypto.lenientDecode(s.trim());
		if (bytes.length > MAX_AAD) {
			throw new PqcException(INVALID_REQUEST, "aad or salt too large");
		}
		return bytes;
	}

	// ---------------------------------------------------------------- signatures

	/**
	 * Signs with the active signature key and verifies the signature before returning it.
	 *
	 * @param req payload and format
	 * @return JWS text or base64url COSE
	 */
	public CryptoResponse sign(SignRequest req) {
		present(req, "request");
		ids(req.applicationId(), req.referenceId());
		Format format = present(req.format(), "format");
		access.requireOwner(req.applicationId());
		byte[] data = payload(req.data());
		PqcKeyRecord key = activeKey(req.applicationId(), req.referenceId(), Usage.SIGN);
		PqcKeyBackend b = backendOf(key);
		UnaryOperator<byte[]> signer = m -> {
			byte[] sig = b.sign(key.suite(), key.publicKey(), key.material(), key.context(), m);
			// Verify before release to catch faults in the signing backend.
			if (!Primitives.verify(key.suite(), key.publicKey(), m, sig)) {
				throw new PqcException(CRYPTO_FAILURE);
			}
			return sig;
		};
		String out = format == Format.JWS ? SignedObjects.signJws(key.suite(), key.keyId(), data, signer)
				: b64(SignedObjects.signCose(key.suite(), key.keyId(), data, signer));
		count("sign", key.suite().suiteName());
		return new CryptoResponse(b64(key.keyId()), key.suite().suiteName(), out);
	}

	/**
	 * @param key stored signature key
	 * @return {@code true} when the key may still verify signatures
	 */
	private boolean verifiable(PqcKeyRecord key) {
		return key.usableForRead() && !disabled.contains(key.suite())
				&& (props.getVerifyGraceDays() < 0
						|| clock.instant().isBefore(key.expires().plus(Duration.ofDays(props.getVerifyGraceDays()))));
	}

	/**
	 * Verifies a JWS or COSE object against a stored, still-verifiable key.
	 *
	 * @param req signed object
	 * @return verification result; payload is returned only when valid
	 */
	public VerifyResponse verify(SignRequest req) {
		present(req, "request");
		ids(req.applicationId(), req.referenceId());
		Format format = present(req.format(), "format");
		limit(req.data());
		SignedObjects.Parsed parsed = format == Format.JWS ? SignedObjects.parseJws(req.data())
				: SignedObjects.parseCose(unb64(req.data(), INVALID_SIGNATURE_OBJECT));
		count("verify", parsed.suite().suiteName());
		return lookup(req.applicationId(), req.referenceId(), parsed.keyId())
				.filter(this::verifiable)
				.filter(k -> parsed.verify(k.suite(), k.publicKey()))
				.map(k -> new VerifyResponse(true, b64(k.keyId()), k.suite().suiteName(), b64(parsed.payload())))
				.orElse(new VerifyResponse(false, null, null, null));
	}

	// ---------------------------------------------------------------- migration

	/**
	 * Migrates a batch. Idempotent: items already protected by the active key are returned unchanged.
	 *
	 * @param req migration batch
	 * @return per-item results
	 */
	public MigrationResponse migrate(MigrationRequest req) {
		present(req, "request");
		ids(req.applicationId(), req.referenceId());
		access.requireOwner(req.applicationId());
		MigrationMode mode = req.mode() == null ? MigrationMode.REENCRYPT : req.mode();
		List<MigrationItem> items = present(req.items(), "items");
		if (items.isEmpty() || items.size() > props.getMaxBatchSize()) {
			throw new PqcException(INVALID_REQUEST, "invalid batch size");
		}
		PqcKeyRecord target = activeKey(req.applicationId(), req.referenceId(), Usage.ENCRYPT);
		List<MigrationResult> results = new ArrayList<>(items.size());
		for (MigrationItem item : items) {
			String id = item == null ? null : item.id();
			try {
				limit(present(item, "item").data());
				byte[] raw = LegacyCrypto.lenientDecode(item.data().trim());
				byte[] out = mode == MigrationMode.REENCRYPT ? reencrypt(target, item, raw) : rewrap(target, item, raw);
				results.add(new MigrationResult(id, true, b64(out), null));
			} catch (PqcException e) {
				count("migrate-failed", target.suite().suiteName());
				results.add(new MigrationResult(id, false, null, e.reason().code()));
			}
		}
		LOG.info("PQC audit op=migrate mode={} target={} app={} ref={} items={} user={}", mode, b64(target.keyId()),
				target.applicationId(), target.referenceId(), items.size(), access.user());
		return new MigrationResponse(b64(target.keyId()), results);
	}

	/**
	 * Decrypts {@code raw} and encrypts the plaintext under {@code target}.
	 *
	 * @param target active encryption key
	 * @param item original item
	 * @param raw decoded ciphertext
	 * @return the new envelope
	 */
	private byte[] reencrypt(PqcKeyRecord target, MigrationItem item, byte[] raw) {
		String app = target.applicationId(), ref = target.referenceId();
		byte[] plaintext;
		// Decoded before anything is opened, so a bad value cannot leave plaintext behind.
		byte[] aad = Envelope.isEnvelope(raw) && Envelope.parse(raw).format() == Envelope.Format.NATIVE
				? optional(item.aad()) : legacyBytes(item.aad());
		legacyBytes(item.legacySalt());
		if (Envelope.isEnvelope(raw)) {
			Opened opened = open(app, ref, raw, item.aad(), item.legacySalt());
			plaintext = opened.plaintext();
			if (opened.header().format() == Envelope.Format.NATIVE && Arrays.equals(opened.keyId(), target.keyId())) {
				wipe(plaintext);
				return raw;
			}
		} else {
			requireLegacy();
			plaintext = legacy.decrypt(app, ref, item);
		}
		byte[] check = null;
		try {
			byte[] out = Envelope.encrypt(target.suite(), target.keyId(), target.publicKey(), plaintext, aad);
			check = open(app, ref, out, b64(aad), null).plaintext();
			if (!MessageDigest.isEqual(plaintext, check)) {
				throw new PqcException(CRYPTO_FAILURE);
			}
			count("migrate-reencrypt", target.suite().suiteName());
			return out;
		} finally {
			wipe(plaintext, check);
		}
	}

	/**
	 * Replaces only the key header of {@code raw}, keeping the data key.
	 *
	 * @param target active encryption key
	 * @param item original item
	 * @param raw decoded header or legacy header
	 * @return the new header
	 */
	private byte[] rewrap(PqcKeyRecord target, MigrationItem item, byte[] raw) {
		String app = target.applicationId(), ref = target.referenceId();
		byte[] dek;
		Envelope.Format format;
		boolean alreadyCurrent = false;
		if (Envelope.isEnvelope(raw)) {
			Envelope.Header header = Envelope.parse(raw);
			if (header.length() != raw.length) {
				throw new PqcException(INVALID_REQUEST, "only the key header is expected");
			}
			format = header.format();
			alreadyCurrent = Arrays.equals(header.keyId(), target.keyId());
			dek = unwrap(app, ref, header);
		} else {
			requireLegacy();
			LegacyCrypto.Unwrapped unwrapped = legacy.unwrapHeader(app, ref, item);
			format = unwrapped.format();
			dek = unwrapped.dek();
		}
		byte[] check = null;
		try {
			if (alreadyCurrent) {
				return raw;
			}
			byte[] out = Envelope.wrapKey(target.suite(), target.keyId(), target.publicKey(), format, dek);
			check = unwrap(app, ref, Envelope.parse(out));
			if (!MessageDigest.isEqual(dek, check)) {
				throw new PqcException(CRYPTO_FAILURE);
			}
			count("migrate-rewrap", target.suite().suiteName());
			return out;
		} finally {
			wipe(dek, check);
		}
	}

	/**
	 * Requires legacy migration to be enabled and wired.
	 *
	 * @throws PqcException if legacy migration is disabled
	 */
	private void requireLegacy() {
		if (!props.isAllowLegacyMigration() || legacy == null) {
			throw new PqcException(UNSUPPORTED_SUITE, "legacy migration is disabled");
		}
	}
}
