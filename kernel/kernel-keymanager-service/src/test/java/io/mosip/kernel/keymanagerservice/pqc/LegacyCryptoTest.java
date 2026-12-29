package io.mosip.kernel.keymanagerservice.pqc;

import static io.mosip.kernel.keymanagerservice.pqc.crypto.PqcCryptoTest.fails;
import static org.junit.Assert.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import javax.crypto.spec.SecretKeySpec;

import org.junit.Test;

import io.mosip.kernel.core.util.CryptoUtil;
import io.mosip.kernel.cryptomanager.constant.CryptomanagerConstant;
import io.mosip.kernel.cryptomanager.dto.CryptomanagerResponseDto;
import io.mosip.kernel.cryptomanager.service.CryptomanagerService;
import io.mosip.kernel.cryptomanager.util.CryptomanagerUtils;
import io.mosip.kernel.keymanagerservice.pqc.PqcDtos.EnvelopeFormatHint;
import io.mosip.kernel.keymanagerservice.pqc.PqcDtos.MigrationItem;
import io.mosip.kernel.keymanagerservice.pqc.crypto.Bytes;
import io.mosip.kernel.keymanagerservice.pqc.crypto.Envelope;
import io.mosip.kernel.keymanagerservice.pqc.crypto.PqcException;

public class LegacyCryptoTest {

	private final CryptomanagerService service = mock(CryptomanagerService.class);
	private final CryptomanagerUtils utils = mock(CryptomanagerUtils.class);
	private final LegacyCrypto legacy = new LegacyCrypto(service, utils);

	private static MigrationItem item(byte[] data, String aad, String salt, EnvelopeFormatHint hint) {
		return new MigrationItem("i", CryptoUtil.encodeToURLSafeBase64(data), aad, salt, null, hint);
	}

	@Test
	public void decryptAndUnwrap() {
		CryptomanagerResponseDto response = new CryptomanagerResponseDto();
		response.setData(CryptoUtil.encodeToURLSafeBase64("plain".getBytes()));
		when(service.decrypt(any())).thenReturn(response);
		byte[] body = Bytes.concat(CryptomanagerConstant.VERSION_RSA_2048, new byte[288]);
		assertArrayEquals("plain".getBytes(), legacy.decrypt("TEST", "r", item(body, null, null, null)));
		fails(PqcException.Code.INVALID_REQUEST, () -> legacy.decrypt("TEST", "r", item(body, "YWJj", null, null)));

		when(service.decrypt(any())).thenThrow(new RuntimeException("no"));
		fails(PqcException.Code.DECRYPT_FAILED, () -> legacy.decrypt("TEST", "r", item(body, null, null, null)));

		when(utils.getDecryptedSymmetricKey(any())).thenReturn(new SecretKeySpec(new byte[32], "AES"));
		LegacyCrypto.Unwrapped r2 = legacy.unwrapHeader("TEST", "r", item(body, null, null, null));
		assertEquals(Envelope.Format.LEGACY_R2, r2.format());
		fails(PqcException.Code.INVALID_REQUEST,
				() -> legacy.unwrapHeader("TEST", "r", item(body, null, null, EnvelopeFormatHint.LEGACY_TRAILING_IV)));

		byte[] older = new byte[288];
		assertEquals(Envelope.Format.LEGACY_TRAILING_IV,
				legacy.unwrapHeader("TEST", "r", item(older, "YQ==", null, EnvelopeFormatHint.LEGACY_TRAILING_IV)).format());
		assertEquals(Envelope.Format.LEGACY_EXTERNAL_IV, legacy.unwrapHeader("TEST", "r",
				item(new byte[256], null, "c2FsdA", EnvelopeFormatHint.LEGACY_EXTERNAL_IV)).format());
		fails(PqcException.Code.INVALID_REQUEST, () -> legacy.unwrapHeader("TEST", "r", item(older, null, null, null)));
		fails(PqcException.Code.DECRYPT_FAILED, () -> legacy.unwrapHeader("TEST", "r",
				item(new byte[10], null, null, EnvelopeFormatHint.LEGACY_TRAILING_IV)));

		when(utils.getDecryptedSymmetricKey(any())).thenReturn(new SecretKeySpec(new byte[16], "AES"));
		fails(PqcException.Code.DECRYPT_FAILED, () -> legacy.unwrapHeader("TEST", "r", item(body, null, null, null)));
		fails(PqcException.Code.DECRYPT_FAILED, () -> LegacyCrypto.lenientDecode("%%%"));
		assertArrayEquals(new byte[] { (byte) 0xfb }, LegacyCrypto.lenientDecode("-w"));
		assertArrayEquals(new byte[] { (byte) 0xfb, (byte) 0xff }, LegacyCrypto.lenientDecode("+/8="));
	}
}
