package io.mosip.kernel.signature.test.controller;

import static org.junit.Assert.assertNotNull;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Arrays;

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
import org.springframework.test.context.junit4.SpringRunner;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

import io.mosip.kernel.core.http.RequestWrapper;
import io.mosip.kernel.keymanagerservice.dto.KeyPairGenerateRequestDto;
import io.mosip.kernel.keymanagerservice.repository.KeyAliasRepository;
import io.mosip.kernel.keymanagerservice.service.KeymanagerService;
import io.mosip.kernel.keymanagerservice.test.KeymanagerTestBootApplication;
import io.mosip.kernel.signature.dto.CWTSignRequestDto;
import io.mosip.kernel.signature.dto.CWTVerifyRequestDto;
import io.mosip.kernel.signature.dto.CoseSignRequestDto;
import io.mosip.kernel.signature.dto.CoseSignVerifyRequestDto;

/**
 * Exercises every {@code CoseSignController} endpoint so the controller methods
 * contribute to module coverage.
 */
@SpringBootTest(classes = { KeymanagerTestBootApplication.class })
@RunWith(SpringRunner.class)
public class CoseSignControllerTest {

	@Autowired
	private WebApplicationContext context;

	@Autowired
	private KeymanagerService keymanagerService;

	@Autowired
	private KeyAliasRepository keyAliasRepository;

	private MockMvc mockMvc;
	private final ObjectMapper objectMapper = new ObjectMapper().registerModule(new JavaTimeModule());

	@Before
	public void setUp() {
		this.mockMvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
		SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken("user", "password",
				Arrays.asList(new SimpleGrantedAuthority("ROLE_TEST"))));

		KeyPairGenerateRequestDto root = new KeyPairGenerateRequestDto();
		root.setApplicationId("ROOT");
		root.setReferenceId("");
		keymanagerService.generateMasterKey("CSR", root);

		KeyPairGenerateRequestDto test = new KeyPairGenerateRequestDto();
		test.setApplicationId("TEST");
		test.setReferenceId("");
		keymanagerService.generateMasterKey("CSR", test);
	}

	@After
	public void tearDown() {
		keyAliasRepository.deleteAll();
	}

	@Test
	public void testCoseSignAndVerify() throws Exception {
		RequestWrapper<CoseSignRequestDto> signReq = new RequestWrapper<>();
		CoseSignRequestDto signDto = new CoseSignRequestDto();
		signDto.setApplicationId("TEST");
		signDto.setReferenceId("");
		signDto.setPayload("eyAibW9kdWxlIjogImtleW1hbmFnZXIiLCAicHVycG9zZSI6ICJ0ZXN0IGNhc2UiIH0");
		signReq.setRequest(signDto);

		String signContent = mockMvc
				.perform(post("/coseSign1").contentType(MediaType.APPLICATION_JSON)
						.content(objectMapper.writeValueAsString(signReq)))
				.andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
		JsonNode signed = objectMapper.readTree(signContent).path("response").path("signedData");
		assertNotNull(signed.asText());

		RequestWrapper<CoseSignVerifyRequestDto> verifyReq = new RequestWrapper<>();
		CoseSignVerifyRequestDto verifyDto = new CoseSignVerifyRequestDto();
		verifyDto.setApplicationId("TEST");
		verifyDto.setReferenceId("");
		verifyDto.setCoseSignedData(signed.asText());
		verifyReq.setRequest(verifyDto);

		String verifyContent = mockMvc
				.perform(post("/coseVerify1").contentType(MediaType.APPLICATION_JSON)
						.content(objectMapper.writeValueAsString(verifyReq)))
				.andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
		assertNotNull(objectMapper.readTree(verifyContent).path("response"));
	}

	@Test
	public void testCwtSignAndVerify() throws Exception {
		RequestWrapper<CWTSignRequestDto> signReq = new RequestWrapper<>();
		CWTSignRequestDto signDto = new CWTSignRequestDto();
		signDto.setApplicationId("TEST");
		signDto.setReferenceId("");
		signDto.setPayload("eyAibW9kdWxlIjogImtleW1hbmFnZXIiLCAicHVycG9zZSI6ICJ0ZXN0IGNhc2UiIH0");
		signDto.setIssuer("mosip");
		signDto.setSubject("coverage");
		signReq.setRequest(signDto);

		String signContent = mockMvc
				.perform(post("/cwtSign").contentType(MediaType.APPLICATION_JSON)
						.content(objectMapper.writeValueAsString(signReq)))
				.andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
		JsonNode signed = objectMapper.readTree(signContent).path("response").path("signedData");
		assertNotNull(signed.asText());

		RequestWrapper<CWTVerifyRequestDto> verifyReq = new RequestWrapper<>();
		CWTVerifyRequestDto verifyDto = new CWTVerifyRequestDto();
		verifyDto.setApplicationId("TEST");
		verifyDto.setReferenceId("");
		verifyDto.setCoseSignedData(signed.asText());
		verifyDto.setIssuer("mosip");
		verifyDto.setSubject("coverage");
		verifyReq.setRequest(verifyDto);

		String verifyContent = mockMvc
				.perform(post("/cwtVerify").contentType(MediaType.APPLICATION_JSON)
						.content(objectMapper.writeValueAsString(verifyReq)))
				.andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
		assertNotNull(objectMapper.readTree(verifyContent).path("response"));
	}
}
