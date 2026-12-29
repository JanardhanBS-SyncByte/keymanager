package io.mosip.kernel.keymanager.hsm.test;

import static org.junit.Assert.assertNotNull;

import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.springframework.test.util.ReflectionTestUtils;

import io.mosip.kernel.keymanager.hsm.constant.KeymanagerConstant;
import io.mosip.kernel.keymanager.hsm.impl.KeyStoreImpl;

/**
 * Loads {@link KeyStoreImpl} through PKCS12 and JCE configuration branches.
 */
public class KeyStoreImplCoverageTest {

	@Rule
	public TemporaryFolder folder = new TemporaryFolder();

	private void applyCommon(KeyStoreImpl store) {
		ReflectionTestUtils.setField(store, "symmetricKeyAlgorithm", "AES");
		ReflectionTestUtils.setField(store, "symmetricKeyLength", 256);
		ReflectionTestUtils.setField(store, "asymmetricKeyAlgorithm", "RSA");
		ReflectionTestUtils.setField(store, "asymmetricKeyLength", 2048);
		ReflectionTestUtils.setField(store, "signAlgorithm", "SHA256withRSA");
		ReflectionTestUtils.setField(store, "enableKeyReferenceCache", true);
		ReflectionTestUtils.setField(store, "asymmetricECKeyAlgorithm", "EC");
		ReflectionTestUtils.setField(store, "keystorePass", "1234");
	}

	@Test
	public void shouldLoadPkcs12KeystoreFromProperties() throws Exception {
		Path p12 = folder.newFolder("pkcs12").toPath().resolve("ks.p12");
		KeyStoreImpl store = new KeyStoreImpl();
		applyCommon(store);
		ReflectionTestUtils.setField(store, "keystoreType", KeymanagerConstant.KEYSTORE_TYPE_PKCS12);
		ReflectionTestUtils.setField(store, "configPath", p12.toAbsolutePath().toString());
		store.afterPropertiesSet();
		assertNotNull(store.getKeystoreProviderName());
		assertNotNull(store.getAllAlias());
	}

	@Test
	public void shouldMergeJceParamsAndLoadConfiguredClass() throws Exception {
		Path p12 = folder.newFolder("jce").toPath().resolve("ks.p12");
		KeyStoreImpl store = new KeyStoreImpl();
		applyCommon(store);
		ReflectionTestUtils.setField(store, "keystoreType", "JCE");
		Map<String, String> jce = new HashMap<>();
		jce.put(KeymanagerConstant.JCE_CLAZZ_NAME, KeymanagerConstant.PKCS12_KS_IMPL_CLAZZ);
		jce.put(KeymanagerConstant.CONFIG_FILE_PATH, p12.toAbsolutePath().toString());
		jce.put(KeymanagerConstant.PKCS11_KEYSTORE_PASSWORD, "1234");
		store.setJce(jce);
		store.afterPropertiesSet();
		assertNotNull(store.getKeystoreProviderName());
	}
}
