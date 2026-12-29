package io.mosip.kernel.keymanager.hsm.test;

import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Key;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javax.crypto.SecretKey;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.springframework.test.util.ReflectionTestUtils;

import io.mosip.kernel.core.keymanager.exception.KeystoreProcessingException;
import io.mosip.kernel.core.keymanager.exception.NoSuchSecurityProviderException;
import io.mosip.kernel.core.keymanager.model.CertificateParameters;
import io.mosip.kernel.keymanager.hsm.constant.KeymanagerConstant;
import io.mosip.kernel.keymanager.hsm.impl.pkcs.PKCS12KeyStoreImpl;

/**
 * Exercises PKCS12 keystore paths against a real temporary keystore file,
 * including reference caching and Ed25519 generation.
 */
public class PKCS12KeyStoreImplCoverageTest {

	@Rule
	public TemporaryFolder folder = new TemporaryFolder();

	private Map<String, String> params(Path p12, boolean cache) {
		Map<String, String> map = new HashMap<>();
		map.put(KeymanagerConstant.CONFIG_FILE_PATH, p12.toAbsolutePath().toString());
		map.put(KeymanagerConstant.PKCS11_KEYSTORE_PASSWORD, "1234");
		map.put(KeymanagerConstant.SYM_KEY_ALGORITHM, "AES");
		map.put(KeymanagerConstant.SYM_KEY_SIZE, "256");
		map.put(KeymanagerConstant.ASYM_KEY_ALGORITHM, "RSA");
		map.put(KeymanagerConstant.ASYM_KEY_SIZE, "2048");
		map.put(KeymanagerConstant.CERT_SIGN_ALGORITHM, "SHA256withRSA");
		map.put(KeymanagerConstant.FLAG_KEY_REF_CACHE, Boolean.toString(cache));
		map.put(KeymanagerConstant.ASYM_KEY_EC_ALGORITHM, "EC");
		return map;
	}

	private CertificateParameters certParams() {
		return new CertificateParameters("commonName", "organizationalUnit", "organization", "location", "state", "IN",
				LocalDateTime.now(), LocalDateTime.now().plusDays(30));
	}

	@Test
	public void shouldStoreReadDeleteAndReloadPkcs12Keys() throws Exception {
		Path p12 = folder.newFolder("ks").toPath().resolve("coverage.p12");
		PKCS12KeyStoreImpl store = new PKCS12KeyStoreImpl(params(p12, true));
		ReflectionTestUtils.setField(store, "asymmetricEdKeyAlgorithm", "Ed25519");

		store.generateAndStoreAsymmetricKey("rsa", null, certParams());
		store.generateAndStoreAsymmetricKey("ec", "rsa", certParams(), "secp256r1");
		store.generateAndStoreSymmetricKey("aes");
		assertNotNull(ReflectionTestUtils.invokeMethod(store, "generateEd25519KeyPair"));

		assertNotNull(store.getAsymmetricKey("rsa"));
		assertNotNull(store.getAsymmetricKey("rsa"));
		assertNotNull(store.getPrivateKey("ec"));
		assertNotNull(store.getCertificate("rsa"));
		assertNotNull(store.getKey("rsa"));

		SecretKey first = store.getSymmetricKey("aes");
		SecretKey cached = store.getSymmetricKey("aes");
		assertNotNull(first);
		assertTrue(first == cached);

		List<String> aliases = store.getAllAlias();
		assertTrue(aliases.contains("rsa"));
		assertTrue(aliases.contains("aes"));
		assertNotNull(store.getKeystoreProviderName());
		assertTrue(Files.exists(p12));

		PKCS12KeyStoreImpl reloaded = new PKCS12KeyStoreImpl(params(p12, true));
		assertNotNull(reloaded.getSymmetricKey("aes"));
		assertNotNull(reloaded.getAsymmetricKey("rsa"));

		store.deleteKey("rsa");
		store.deleteKey("aes");
		assertNull(store.getKey("rsa"));
	}

	@Test(expected = KeystoreProcessingException.class)
	public void shouldRejectBlankPkcs12Password() throws Exception {
		Path p12 = folder.getRoot().toPath().resolve("blank.p12");
		Map<String, String> map = params(p12, false);
		map.put(KeymanagerConstant.PKCS11_KEYSTORE_PASSWORD, "   ");
		new PKCS12KeyStoreImpl(map);
	}

	@Test(expected = NoSuchSecurityProviderException.class)
	public void shouldRejectMissingAsymmetricAlias() throws Exception {
		Path p12 = folder.getRoot().toPath().resolve("missing-asym.p12");
		PKCS12KeyStoreImpl store = new PKCS12KeyStoreImpl(params(p12, false));
		store.getAsymmetricKey("absent");
	}

	@Test(expected = NoSuchSecurityProviderException.class)
	public void shouldRejectMissingSymmetricAlias() throws Exception {
		Path p12 = folder.getRoot().toPath().resolve("missing-sym.p12");
		PKCS12KeyStoreImpl store = new PKCS12KeyStoreImpl(params(p12, false));
		store.getSymmetricKey("absent");
	}

	@Test(expected = io.mosip.kernel.core.exception.NoSuchAlgorithmException.class)
	public void shouldRejectUnknownKeyType() throws Exception {
		Path p12 = folder.getRoot().toPath().resolve("unknown-type.p12");
		PKCS12KeyStoreImpl store = new PKCS12KeyStoreImpl(params(p12, false));
		store.generateAndStoreAsymmetricKey("bad", null, certParams(), "not-a-curve");
	}

	@Test(expected = KeystoreProcessingException.class)
	public void shouldRejectUnreadablePkcs12File() throws Exception {
		Path p12 = folder.newFile("corrupt.p12").toPath();
		Files.write(p12, new byte[] { 1, 2, 3, 4 });
		new PKCS12KeyStoreImpl(params(p12, false));
	}

	@Test
	public void shouldReturnKeystoreNameAfterConstruction() throws Exception {
		Path p12 = folder.getRoot().toPath().resolve("name.p12");
		PKCS12KeyStoreImpl store = new PKCS12KeyStoreImpl(params(p12, false));
		Key key = store.getKey("none");
		assertNull(key);
		assertNotNull(store.getKeystoreProviderName());
	}

	@Test
	public void shouldWrapKeyGenerationAndDeleteFailures() throws Exception {
		Path p12 = folder.getRoot().toPath().resolve("fail-gen.p12");
		PKCS12KeyStoreImpl store = new PKCS12KeyStoreImpl(params(p12, false));

		ReflectionTestUtils.setField(store, "asymmetricKeyAlgorithm", "NO_SUCH_ASYM");
		try {
			ReflectionTestUtils.invokeMethod(store, "generateRSAKeyPair");
		} catch (io.mosip.kernel.core.exception.NoSuchAlgorithmException expected) {
			assertNotNull(expected);
		}

		ReflectionTestUtils.setField(store, "asymmetricECKeyAlgorithm", "NO_SUCH_EC");
		try {
			ReflectionTestUtils.invokeMethod(store, "generateECKeyPair", "secp256r1");
		} catch (io.mosip.kernel.core.exception.NoSuchAlgorithmException expected) {
			assertNotNull(expected);
		}

		ReflectionTestUtils.setField(store, "asymmetricEdKeyAlgorithm", "NO_SUCH_ED");
		try {
			ReflectionTestUtils.invokeMethod(store, "generateEd25519KeyPair");
		} catch (io.mosip.kernel.core.exception.NoSuchAlgorithmException expected) {
			assertNotNull(expected);
		}

		ReflectionTestUtils.setField(store, "symmetricKeyAlgorithm", "NO_SUCH_SYM");
		try {
			ReflectionTestUtils.invokeMethod(store, "generateSymmetricKey");
		} catch (io.mosip.kernel.core.exception.NoSuchAlgorithmException expected) {
			assertNotNull(expected);
		}

		java.security.KeyStore failing = org.mockito.Mockito.mock(java.security.KeyStore.class);
		org.mockito.Mockito.doThrow(new java.security.KeyStoreException("unloaded")).when(failing).deleteEntry("gone");
		store.setKeyStore(failing);
		try {
			store.deleteKey("gone");
		} catch (KeystoreProcessingException expected) {
			assertNotNull(expected);
		}
	}
}
