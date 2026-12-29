package io.mosip.kernel.keymanagerservice.pqc;

import static org.junit.Assert.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Base64;
import java.util.List;
import java.util.Map;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.test.context.support.WithUserDetails;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.junit4.SpringRunner;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

import io.mosip.kernel.core.http.RequestWrapper;
import io.mosip.kernel.core.util.CryptoUtil;
import io.mosip.kernel.cryptomanager.dto.CryptomanagerRequestDto;
import io.mosip.kernel.cryptomanager.service.CryptomanagerService;
import io.mosip.kernel.keymanagerservice.dto.KeyPairGenerateRequestDto;
import io.mosip.kernel.keymanagerservice.pqc.PqcDtos.*;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import io.mosip.kernel.keymanagerservice.test.KeymanagerTestBootApplication;

@SpringBootTest(classes = KeymanagerTestBootApplication.class, properties = {
		"mosip.kernel.keymanager.pqc.enabled=true",
		"mosip.kernel.keymanager.pqc.backend=TOKEN",
		"mosip.kernel.keymanager.pqc.token-keystore-class=io.mosip.kernel.keymanagerservice.pqc.crypto.PqcCryptoTest$InMemoryToken",
		"mosip.kernel.keymanager.pqc.admin-roles=TEST",
		"mosip.kernel.keymanager.pqc.encrypt-roles=TEST",
		"mosip.kernel.keymanager.pqc.decrypt-roles=TEST",
		"mosip.kernel.keymanager.pqc.sign-roles=TEST",
		"mosip.kernel.keymanager.pqc.read-roles=TEST",
		"mosip.kernel.keymanager.pqc.migrate-roles=TEST" })
@RunWith(SpringRunner.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
public class PqcIntegrationTest {

	private static final String DATA = CryptoUtil.encodeToURLSafeBase64("packet-bytes".getBytes());

	@Autowired
	private WebApplicationContext context;
	@Autowired
	private KeymanagerService keymanagerService;
	@Autowired
	private CryptomanagerService cryptomanagerService;
	@Autowired
	private io.mosip.kernel.keymanagerservice.repository.KeyAliasRepository keyAliasRepository;
	@Autowired
	private io.mosip.kernel.keymanagerservice.repository.KeyStoreRepository keyStoreRepository;

	private MockMvc mockMvc;
	private final ObjectMapper mapper = new ObjectMapper().registerModule(new JavaTimeModule());

	@After
	public void tearDown() {
		keyStoreRepository.deleteAll();
		keyAliasRepository.deleteAll();
	}

	@Before
	public void setUp() {
		keyStoreRepository.deleteAll();
		keyAliasRepository.deleteAll();
		mockMvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
		SecurityContextHolder.getContext().setAuthentication(UsernamePasswordAuthenticationToken.authenticated(
				"test", "mosip", List.of(new SimpleGrantedAuthority("ROLE_TEST"))));
		KeyPairGenerateRequestDto root = new KeyPairGenerateRequestDto();
		root.setApplicationId("ROOT");
		root.setReferenceId("");
		keymanagerService.generateMasterKey("CSR", root);
		KeyPairGenerateRequestDto test = new KeyPairGenerateRequestDto();
		test.setApplicationId("TEST");
		test.setReferenceId("");
		keymanagerService.generateMasterKey("CSR", test);
	}

	private JsonNode call(String path, Object body) throws Exception {
		RequestWrapper<Object> wrapper = new RequestWrapper<>();
		wrapper.setId("mosip.pqc");
		wrapper.setVersion("1.0");
		wrapper.setRequest(body);
		MvcResult result = mockMvc.perform(post("/pqc" + path).with(user("test").roles("TEST"))
				.contentType(MediaType.APPLICATION_JSON).content(mapper.writeValueAsBytes(wrapper)))
				.andExpect(status().isOk()).andReturn();
		return mapper.readTree(result.getResponse().getContentAsByteArray());
	}

	private JsonNode ok(String path, Object body) throws Exception {
		JsonNode response = call(path, body);
		assertTrue(path + " -> " + response, response.path("errors").isNull() || response.path("errors").isEmpty());
		return response.get("response");
	}

	@Test
	@WithUserDetails("test")
	public void endpointsAndLegacyMigration() throws Exception {
		ok("/keys/generate", new KeyRequest("TEST", "pqc", "ENCRYPT", null));
		ok("/keys/generate", new KeyRequest("TEST", "pqc", "SIGN", null));
		assertEquals("ACTIVE", ok("/keys/public", new KeyRequest("TEST", "pqc", "ENCRYPT", null)).get("status").asText());
		assertEquals(2, ok("/keys/list", new KeyRequest("TEST", "pqc", null, null)).size());
		assertEquals("AKP", ok("/keys/jwks", new KeyRequest("TEST", "pqc", null, null)).get("keys").get(0).get("kty").asText());

		String envelope = ok("/encrypt", new CryptoRequest("TEST", "pqc", DATA, null, null)).get("data").asText();
		assertEquals(DATA, ok("/decrypt", new CryptoRequest("TEST", "pqc", envelope, null, null)).get("data").asText());

		for (Format format : Format.values()) {
			String signed = ok("/sign", new SignRequest("TEST", "pqc", format, DATA)).get("data").asText();
			assertTrue(ok("/verify", new SignRequest("TEST", "pqc", format, signed)).get("valid").asBoolean());
		}

		CryptomanagerRequestDto legacy = new CryptomanagerRequestDto();
		legacy.setApplicationId("TEST");
		legacy.setReferenceId("pqc");
		legacy.setData(DATA);
		String cipher = cryptomanagerService.encrypt(legacy).getData();
		byte[] raw = CryptoUtil.decodeURLSafeBase64(cipher);
		int split = indexOf(raw, "#KEY_SPLITTER#".getBytes());
		String header = CryptoUtil.encodeToURLSafeBase64(java.util.Arrays.copyOf(raw, split));

		JsonNode migrated = ok("/migrate", new MigrationRequest("TEST", "pqc", MigrationMode.REENCRYPT,
				List.of(new MigrationItem("a", cipher, null, null, null, null))));
		assertTrue(migrated.get("results").get(0).get("migrated").asBoolean());
		assertEquals(DATA, ok("/decrypt", new CryptoRequest("TEST", "pqc",
				migrated.get("results").get(0).get("data").asText(), null, null)).get("data").asText());

		JsonNode rewrapped = ok("/migrate", new MigrationRequest("TEST", "pqc", MigrationMode.REWRAP_HEADER,
				List.of(new MigrationItem("b", header, null, null, null, null))));
		assertTrue(rewrapped.toString(), rewrapped.get("results").get(0).get("migrated").asBoolean());

		String keyId = ok("/keys/public", new KeyRequest("TEST", "pqc", "ENCRYPT", null)).get("keyId").asText();
		ok("/keys/rotate", new KeyRequest("TEST", "pqc", "ENCRYPT", null));
		assertEquals(DATA, ok("/decrypt", new CryptoRequest("TEST", "pqc", envelope, null, null)).get("data").asText());
		ok("/keys/revoke", new KeyIdRequest("TEST", "pqc", keyId));
		assertEquals("DESTROYED", ok("/keys/destroy", new KeyIdRequest("TEST", "pqc", keyId)).get("status").asText());
		String active = ok("/keys/public", new KeyRequest("TEST", "pqc", "ENCRYPT", null)).get("keyId").asText();
		ok("/keys/retire", new KeyIdRequest("TEST", "pqc", active));

		MvcResult deniedCall = mockMvc.perform(post("/pqc/encrypt").with(user("individual").roles("INDIVIDUAL"))
				.contentType(MediaType.APPLICATION_JSON)
				.content(mapper.writeValueAsBytes(wrap(new CryptoRequest("TEST", "pqc", DATA, null, null)))))
				.andReturn();
		assertTrue(deniedCall.getResponse().getStatus() >= 400
				|| mapper.readTree(deniedCall.getResponse().getContentAsByteArray()).path("response").isMissingNode()
				|| mapper.readTree(deniedCall.getResponse().getContentAsByteArray()).path("response").isNull());
		JsonNode denied = call("/keys/rewrap", new KeyRequest("TEST", "pqc", null, null));
		assertEquals("KER-PQC-009", denied.get("errors").get(0).get("errorCode").asText());
	}

	private static RequestWrapper<Object> wrap(Object body) {
		RequestWrapper<Object> wrapper = new RequestWrapper<>();
		wrapper.setRequest(body);
		return wrapper;
	}

	private static int indexOf(byte[] data, byte[] needle) {
		outer: for (int i = 0; i <= data.length - needle.length; i++) {
			for (int j = 0; j < needle.length; j++) {
				if (data[i + j] != needle[j]) {
					continue outer;
				}
			}
			return i;
		}
		throw new AssertionError("splitter missing");
	}
}
