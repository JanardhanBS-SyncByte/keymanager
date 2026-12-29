package io.mosip.kernel.keymanagerservice.pqc;

import static io.mosip.kernel.keymanagerservice.pqc.crypto.PqcException.Code.*;
import static org.junit.Assert.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import javax.sql.DataSource;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import static io.mosip.kernel.keymanagerservice.pqc.crypto.PqcCryptoTest.fails;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.mosip.kernel.core.http.RequestWrapper;
import io.mosip.kernel.core.keymanager.spi.ECKeyStore;
import io.mosip.kernel.keymanagerservice.entity.KeyPolicy;
import io.mosip.kernel.keymanagerservice.helper.KeymanagerDBHelper;
import io.mosip.kernel.keymanagerservice.pqc.PqcDtos.*;
import io.mosip.kernel.keymanagerservice.pqc.crypto.*;

public class PqcServiceTest {

	private static final String DATA = Bytes.b64("hello world".getBytes());
	private Clock clock = Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC);
	private KeymanagerDBHelper db;
	private PqcKeyRepository repo;
	private JdbcTemplate jdbc;
	private ECKeyStore store;
	private PqcProperties props;
	private PqcService service;
	private SimpleMeterRegistry meters;

	public static String schema() throws Exception {
		String all = new ClassPathResource("schema.sql").getContentAsString(StandardCharsets.UTF_8);
		return all.substring(all.indexOf("CREATE TABLE IF NOT EXISTS keymgr.pqc_key_store"));
	}

	@Before
	public void setUp() throws Exception {
		DataSource ds = new DriverManagerDataSource("jdbc:h2:mem:" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1", "sa", "");
		new ResourceDatabasePopulator(new ByteArrayResource(schema().replace("keymgr.", "").getBytes())).execute(ds);
		jdbc = new JdbcTemplate(ds);
		repo = new PqcKeyRepository(ds);
		repo.checkSchema();
		KeyPolicy policy = new KeyPolicy("APP", 30, true, 5, "alice, bob");
		db = mock(KeymanagerDBHelper.class);
		when(db.getKeyPolicyFromCache(anyString())).thenReturn(Optional.empty());
		when(db.getKeyPolicyFromCache("APP")).thenReturn(Optional.of(policy));
		when(db.getKeyPolicyFromCache("OTHER")).thenReturn(Optional.of(new KeyPolicy("OTHER", 30, true, 5, "NA")));
		store = PqcCryptoTest.keyStore();
		props = new PqcProperties();
		meters = new SimpleMeterRegistry();
		service = build(props, "kek1");
		login("alice");
	}

	@After
	public void tearDown() {
		SecurityContextHolder.clearContext();
		jdbc.execute("SHUTDOWN");
	}

	private PqcService build(PqcProperties p, String alias) {
		return new PqcService(p, repo, new PqcAccessControl(db), null,
				List.of(new KeystoreWrappedBackend(store, alias)), meters, clock);
	}

	private static void login(String user) {
		SecurityContextHolder.getContext().setAuthentication(
				UsernamePasswordAuthenticationToken.authenticated(user, null, List.of()));
	}

	private static KeyRequest key(String usage) {
		return new KeyRequest("APP", "ref", usage, null);
	}

	private static CryptoRequest crypto(String data) {
		return new CryptoRequest("APP", "ref", data, null, null);
	}

	private static KeyIdRequest id(KeyInfo k) {
		return new KeyIdRequest("APP", "ref", k.keyId());
	}

	@Test
	public void lifecycle() {
		KeyInfo k1 = service.generate(key("ENCRYPT"), false);
		assertEquals("MLKEM1024-ECDH-P384-SHA3-256", k1.suite());
		fails(INVALID_STATE, () -> service.generate(key("ENCRYPT"), false));
		String ct = service.encrypt(crypto(DATA)).data();
		assertEquals(DATA, service.decrypt(crypto(ct)).data());

		KeyInfo k2 = service.generate(key("ENCRYPT"), true);
		assertEquals(k2.keyId(), service.encrypt(crypto(DATA)).keyId());
		assertEquals(DATA, service.decrypt(crypto(ct)).data());
		assertEquals(2, service.list(key(null)).size());

		MigrationRequest m = new MigrationRequest("APP", "ref", null,
				List.of(new MigrationItem("1", ct, null, null, null, null),
						new MigrationItem("2", "AAAA", null, null, null, null)));
		MigrationResponse r = service.migrate(m);
		assertEquals(k2.keyId(), r.keyId());
		assertTrue(r.results().get(0).migrated());
		assertEquals("KER-PQC-002", r.results().get(1).errorCode());
		String migrated = r.results().get(0).data();
		assertEquals(migrated, service.migrate(new MigrationRequest("APP", "ref", MigrationMode.REENCRYPT,
				List.of(new MigrationItem("1", migrated, null, null, null, null)))).results().get(0).data());

		fails(INVALID_STATE, () -> service.destroy(id(k2)));
		service.revoke(id(k1));
		fails(DECRYPT_FAILED, () -> service.decrypt(crypto(ct)));
		assertEquals("DESTROYED", service.destroy(id(k1)).status());
		assertNull(jdbc.queryForObject("SELECT private_material FROM pqc_key_store WHERE key_id = ?", String.class, k1.keyId()));

		PqcService moved = build(props, "kek2");
		assertEquals(1, moved.rewrapStoredKeys(key(null)));
		assertEquals(DATA, moved.decrypt(crypto(migrated)).data());

		moved.retire(id(k2));
		fails(KEY_NOT_FOUND, () -> moved.encrypt(crypto(DATA)));
		assertEquals(1.0, meters.counter("mosip.keymanager.pqc.operations", "operation", "rotate",
				"suite", k2.suite()).count(), 0);
	}

	@Test
	public void signaturesAndExpiry() {
		KeyInfo k = service.generate(key("SIGN"), false);
		assertEquals("AKP", service.jwks(key(null)).keys().get(0).get("kty"));
		String jws = service.sign(new SignRequest("APP", "ref", Format.JWS, DATA)).data();
		for (Format f : Format.values()) {
			String signed = service.sign(new SignRequest("APP", "ref", f, DATA)).data();
			VerifyResponse v = service.verify(new SignRequest("APP", "ref", f, signed));
			assertTrue(v.valid());
			assertEquals(DATA, v.payload());
			assertFalse(service.verify(new SignRequest("OTHER", "ref", f, signed)).valid());
		}
		clock = Clock.offset(clock, Duration.ofDays(31));
		PqcService later = build(props, "kek1");
		fails(KEY_NOT_FOUND, () -> later.sign(new SignRequest("APP", "ref", Format.JWS, DATA)));
		assertFalse(later.verify(new SignRequest("APP", "ref", Format.JWS, jws)).valid());
		props.setVerifyGraceDays(5);
		assertTrue(later.verify(new SignRequest("APP", "ref", Format.JWS, jws)).valid());
		later.revoke(id(k));
		assertFalse(later.verify(new SignRequest("APP", "ref", Format.JWS, jws)).valid());
	}

	@Test
	public void policyAndAccess() {
		fails(UNSUPPORTED_SUITE, () -> service.generate(new KeyRequest("APP", "ref", "SIGN", "ML-DSA-65"), false));
		fails(UNSUPPORTED_SUITE, () -> service.generate(new KeyRequest("APP", "ref", "ENCRYPT", "ML-KEM-1024"), false));
		fails(UNSUPPORTED_SUITE, () -> service.generate(new KeyRequest("APP", "ref", "ENCRYPT", "ML-DSA-87"), false));
		fails(ACCESS_DENIED, () -> service.generate(new KeyRequest("NOPE", "ref", "SIGN", null), false));
		fails(INVALID_REQUEST, () -> service.generate(new KeyRequest("ROOT", "ref", "SIGN", null), false));
		fails(INVALID_REQUEST, () -> service.generate(new KeyRequest("APP", "", "SIGN", null), false));
		PqcProperties weak = new PqcProperties();
		weak.setSignatureSuite("ML-DSA-65");
		fails(UNSUPPORTED_SUITE, () -> build(weak, "kek1"));

		service.generate(key("ENCRYPT"), false);
		String ct = service.encrypt(crypto(DATA)).data();
		fails(DECRYPT_FAILED, () -> service.decrypt(new CryptoRequest("APP", "other", ct, null, null)));
		fails(DECRYPT_FAILED, () -> service.decrypt(new CryptoRequest("OTHER", "ref", ct, null, null)));
		login("mallory");
		fails(ACCESS_DENIED, () -> service.decrypt(crypto(ct)));
		SecurityContextHolder.clearContext();
		fails(ACCESS_DENIED, () -> service.decrypt(crypto(ct)));
	}

	@Test
	public void tamperedDatabaseRowIsRejected() {
		service.generate(key("ENCRYPT"), false);
		jdbc.update("UPDATE pqc_key_store SET app_id = 'OTHER'");
		fails(CRYPTO_FAILURE, () -> service.encrypt(crypto(DATA)));
	}

	@Test
	public void concurrentGenerationYieldsOneKey() throws Exception {
		ExecutorService pool = Executors.newFixedThreadPool(4);
		List<Future<Boolean>> results = new ArrayList<>();
		for (int i = 0; i < 4; i++) {
			results.add(pool.submit(() -> {
				login("alice");
				try {
					service.generate(key("SIGN"), false);
					return true;
				} catch (PqcException e) {
					assertTrue(e.reason() == INVALID_STATE || e.reason() == CRYPTO_FAILURE);
					return false;
				}
			}));
		}
		int ok = 0;
		for (Future<Boolean> f : results) {
			ok += f.get() ? 1 : 0;
		}
		pool.shutdown();
		assertEquals(1, ok);
	}

	@Test
	public void controllerDeniesWithoutMethodSecurity() {
		PqcController c = new PqcController(service, props);
		fails(ACCESS_DENIED, () -> c.encrypt(new RequestWrapper<>()));
		fails(ACCESS_DENIED, () -> c.generate(new RequestWrapper<>()));
		fails(ACCESS_DENIED, () -> c.rotate(new RequestWrapper<>()));
		fails(ACCESS_DENIED, () -> c.list(new RequestWrapper<>()));
		fails(ACCESS_DENIED, () -> c.retire(new RequestWrapper<>()));
		fails(ACCESS_DENIED, () -> c.revoke(new RequestWrapper<>()));
		fails(ACCESS_DENIED, () -> c.destroy(new RequestWrapper<>()));
		fails(ACCESS_DENIED, () -> c.rewrap(new RequestWrapper<>()));
		fails(ACCESS_DENIED, () -> c.publicKey(new RequestWrapper<>()));
		fails(ACCESS_DENIED, () -> c.jwks(new RequestWrapper<>()));
		fails(ACCESS_DENIED, () -> c.decrypt(new RequestWrapper<>()));
		fails(ACCESS_DENIED, () -> c.sign(new RequestWrapper<>()));
		fails(ACCESS_DENIED, () -> c.verify(new RequestWrapper<>()));
		fails(ACCESS_DENIED, () -> c.migrate(new RequestWrapper<>()));
	}

	@Test
	public void requestValidationAndRewrapHeader() {
		fails(INVALID_REQUEST, () -> service.generate(null, false));
		fails(INVALID_REQUEST, () -> service.generate(new KeyRequest("APP", "ref", "HASH", null), false));
		fails(INVALID_REQUEST, () -> service.encrypt(crypto("")));
		fails(INVALID_REQUEST, () -> service.encrypt(new CryptoRequest("APP", "ref", DATA, null, "c2FsdA")));
		fails(CONFIG_ERROR, () -> new PqcService(props, repo, new PqcAccessControl(db), null, List.of(), meters, clock));
		PqcProperties bad = new PqcProperties();
		bad.setMinCategory(2);
		fails(CONFIG_ERROR, () -> build(bad, "kek1"));
		bad.setMinCategory(5);
		bad.setMaxBatchSize(0);
		fails(CONFIG_ERROR, () -> build(bad, "kek1"));
		fails(UNSUPPORTED_SUITE, () -> PqcSuite.fromId(1));
		fails(UNSUPPORTED_SUITE, () -> PqcSuite.fromName("nope"));
		fails(UNSUPPORTED_SUITE, () -> PqcSuite.fromCoseId(-48));
		assertEquals("KER-PQC-001", new PqcException(INVALID_REQUEST).reason().code());
		assertEquals("KER-PQC-008", new PqcException(CRYPTO_FAILURE, new RuntimeException()).reason().code());
		assertNotNull(new CryptoRequest("a", "b", "c", null, null).toString());
		assertNotNull(new CryptoResponse("k", "s", "d").toString());
		assertNotNull(new SignRequest("a", "b", Format.JWS, "d").toString());
		assertNotNull(new VerifyResponse(true, "k", "s", "p").toString());
		assertNotNull(new MigrationItem("id", "d", null, null, null, null).toString());

		when(db.getKeyPolicyFromCache("APP")).thenReturn(Optional.of(new KeyPolicy("APP", 0, true, 5, "alice")));
		fails(CONFIG_ERROR, () -> service.generate(key("ENCRYPT"), false));
		when(db.getKeyPolicyFromCache("APP")).thenReturn(Optional.of(new KeyPolicy("APP", 30, false, 5, "alice")));
		fails(ACCESS_DENIED, () -> service.generate(key("ENCRYPT"), false));
		when(db.getKeyPolicyFromCache("APP")).thenReturn(Optional.of(new KeyPolicy("APP", 30, true, 5, "alice, bob")));

		service.generate(key("ENCRYPT"), false);
		String aad = Bytes.b64("aad".getBytes());
		String ct = service.encrypt(new CryptoRequest("APP", "ref", DATA, aad, null)).data();
		assertEquals(DATA, service.decrypt(new CryptoRequest("APP", "ref", ct, aad, null)).data());
		byte[] raw = Bytes.unb64(ct, INVALID_REQUEST);
		String header = Bytes.b64(java.util.Arrays.copyOf(raw, Envelope.parse(raw).length()));
		MigrationResponse rw = service.migrate(new MigrationRequest("APP", "ref", MigrationMode.REWRAP_HEADER,
				List.of(new MigrationItem("h", header, null, null, null, null))));
		assertTrue(rw.results().get(0).migrated());
		fails(INVALID_REQUEST, () -> service.migrate(new MigrationRequest("APP", "ref", null, List.of())));
		props.setDisabledSuites(List.of("MLKEM1024-ECDH-P384-SHA3-256"));
		fails(UNSUPPORTED_SUITE, () -> build(props, "kek1"));
		props.setDisabledSuites(List.of());

		PqcException access = new PqcException(ACCESS_DENIED, "x");
		assertTrue(access.getErrorText().contains("x"));
		fails(KEY_NOT_FOUND, () -> service.retire(new KeyIdRequest("APP", "ref", Bytes.b64(new byte[32]))));
		KeyInfo enc = service.publicKey(key("ENCRYPT"));
		service.retire(id(enc));
		fails(INVALID_STATE, () -> service.retire(id(enc)));
		service.revoke(id(enc));
		fails(INVALID_STATE, () -> service.revoke(id(enc)));
	}
}
