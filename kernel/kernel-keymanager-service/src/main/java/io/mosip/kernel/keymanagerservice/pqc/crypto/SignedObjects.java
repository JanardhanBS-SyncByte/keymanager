package io.mosip.kernel.keymanagerservice.pqc.crypto;

import static io.mosip.kernel.keymanagerservice.pqc.crypto.Bytes.*;
import static io.mosip.kernel.keymanagerservice.pqc.crypto.PqcException.Code.*;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.function.UnaryOperator;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;

/**
 * Compact JWS (RFC 7515) and COSE_Sign1 (RFC 9052) using the ML-DSA algorithms of RFC 9964.
 */
public final class SignedObjects {

	/** Maximum accepted JWS header or COSE protected-header length. */
	private static final int MAX_HEADER = 1024;
	/** JWS header fields that may appear. */
	private static final Set<String> JWS_FIELDS = Set.of("alg", "kid", "typ");
	/** Strict JSON mapper that rejects duplicate keys and trailing tokens. */
	private static final ObjectMapper JSON = JsonMapper
			.builder(JsonFactory.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build())
			.enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();

	/** Utility class. */
	private SignedObjects() {
	}

	/**
	 * Parsed signed object.
	 *
	 * @param suite signature suite named by the header
	 * @param keyId 32-byte key identifier
	 * @param payload recovered payload
	 * @param signed bytes that were signed
	 * @param signature signature bytes
	 */
	public record Parsed(PqcSuite suite, byte[] keyId, byte[] payload, byte[] signed, byte[] signature) {
		/**
		 * Verifies this object against a stored key.
		 *
		 * @param keySuite suite of the stored key
		 * @param publicKey raw public key of the stored key
		 * @return {@code true} only when the suites match and the signature verifies
		 */
		public boolean verify(PqcSuite keySuite, byte[] publicKey) {
			return keySuite == suite && Primitives.verify(keySuite, publicKey, signed, signature);
		}
	}

	// ---------------------------------------------------------------- JWS

	/**
	 * Produces a compact JWS.
	 *
	 * @param suite signature suite
	 * @param keyId 32-byte key identifier
	 * @param payload payload bytes
	 * @param signer signing operation
	 * @return compact JWS text
	 */
	public static String signJws(PqcSuite suite, byte[] keyId, byte[] payload, UnaryOperator<byte[]> signer) {
		suite.require(PqcSuite.Usage.SIGN);
		String header = "{\"alg\":\"" + suite.suiteName() + "\",\"kid\":\"" + b64(keyId) + "\"}";
		String input = b64(ascii(header)) + "." + b64(payload);
		return input + "." + b64(signer.apply(ascii(input)));
	}

	/**
	 * Parses a compact JWS. Accepts only {@code alg}, {@code kid}, and optional {@code typ}.
	 *
	 * @param jws compact JWS
	 * @return the parsed object
	 * @throws PqcException if the JWS is malformed
	 */
	public static Parsed parseJws(String jws) {
		if (jws == null) {
			throw new PqcException(INVALID_SIGNATURE_OBJECT);
		}
		int first = jws.indexOf('.');
		int second = first < 0 ? -1 : jws.indexOf('.', first + 1);
		if (first <= 0 || first > MAX_HEADER || second <= first + 1 || jws.indexOf('.', second + 1) >= 0) {
			throw new PqcException(INVALID_SIGNATURE_OBJECT);
		}
		try {
			JsonNode header = JSON.readTree(unb64(jws.substring(0, first), INVALID_SIGNATURE_OBJECT));
			if (header == null || !header.isObject()) {
				throw new PqcException(INVALID_SIGNATURE_OBJECT);
			}
			for (Iterator<Map.Entry<String, JsonNode>> it = header.fields(); it.hasNext();) {
				Map.Entry<String, JsonNode> field = it.next();
				if (!JWS_FIELDS.contains(field.getKey()) || !field.getValue().isTextual()) {
					throw new PqcException(INVALID_SIGNATURE_OBJECT);
				}
			}
			if (!header.has("alg") || !header.has("kid")) {
				throw new PqcException(INVALID_SIGNATURE_OBJECT);
			}
			PqcSuite suite = PqcSuite.fromName(header.get("alg").asText()).require(PqcSuite.Usage.SIGN);
			byte[] keyId = requireLength(unb64(header.get("kid").asText(), INVALID_SIGNATURE_OBJECT),
					Envelope.KEY_ID_LENGTH, INVALID_SIGNATURE_OBJECT);
			byte[] payload = unb64(jws.substring(first + 1, second), INVALID_SIGNATURE_OBJECT);
			byte[] signature = unb64(jws.substring(second + 1), INVALID_SIGNATURE_OBJECT);
			return new Parsed(suite, keyId, payload, ascii(jws.substring(0, second)), signature);
		} catch (IOException e) {
			throw new PqcException(INVALID_SIGNATURE_OBJECT);
		}
	}

	/**
	 * Builds a public AKP JWK.
	 *
	 * @param suite signature suite
	 * @param keyId 32-byte key identifier
	 * @param publicKey raw public key
	 * @return JWK fields
	 */
	public static Map<String, String> jwk(PqcSuite suite, byte[] keyId, byte[] publicKey) {
		Map<String, String> jwk = new LinkedHashMap<>();
		jwk.put("kty", "AKP");
		jwk.put("alg", suite.suiteName());
		jwk.put("kid", b64(keyId));
		jwk.put("use", "sig");
		jwk.put("pub", b64(publicKey));
		return jwk;
	}

	/**
	 * RFC 7638 thumbprint of an AKP key.
	 *
	 * @param suite signature suite
	 * @param publicKey raw public key
	 * @return SHA-256 thumbprint
	 */
	public static byte[] jwkThumbprint(PqcSuite suite, byte[] publicKey) {
		return sha256(ascii("{\"alg\":\"" + suite.suiteName() + "\",\"kty\":\"AKP\",\"pub\":\"" + b64(publicKey) + "\"}"));
	}

	// ---------------------------------------------------------------- COSE

	/**
	 * Produces a COSE_Sign1 object, optionally tagged.
	 *
	 * @param suite signature suite
	 * @param keyId 32-byte key identifier
	 * @param payload payload bytes
	 * @param signer signing operation
	 * @return COSE_Sign1 bytes
	 */
	public static byte[] signCose(PqcSuite suite, byte[] keyId, byte[] payload, UnaryOperator<byte[]> signer) {
		suite.require(PqcSuite.Usage.SIGN);
		Cbor header = new Cbor().head(5, 2).integer(1).integer(suite.coseId()).integer(4).bytes(keyId);
		byte[] protectedHeader = header.out();
		byte[] signature = signer.apply(toBeSigned(protectedHeader, payload));
		return new Cbor().head(6, 18).head(4, 4).bytes(protectedHeader).head(5, 0).bytes(payload).bytes(signature).out();
	}

	/**
	 * Builds the COSE {@code Signature1} structure that is signed.
	 *
	 * @param protectedHeader encoded protected header
	 * @param payload payload bytes
	 * @return the to-be-signed bytes
	 */
	private static byte[] toBeSigned(byte[] protectedHeader, byte[] payload) {
		byte[] context = ascii("Signature1");
		return new Cbor().head(4, 4).head(3, context.length).raw(context).bytes(protectedHeader)
				.bytes(new byte[0]).bytes(payload).out();
	}

	/**
	 * Parses a tagged or untagged COSE_Sign1 object.
	 *
	 * @param cose COSE bytes
	 * @return the parsed object
	 * @throws PqcException if the object is malformed
	 */
	public static Parsed parseCose(byte[] cose) {
		Reader in = new Reader(cose);
		if (in.peekMajor() == 6) {
			in.expect(6, 18);
		}
		in.expect(4, 4);
		byte[] protectedHeader = in.bytes();
		if (protectedHeader.length > MAX_HEADER) {
			throw new PqcException(INVALID_SIGNATURE_OBJECT);
		}
		Parsed keys = parseCoseHeaders(new Reader(protectedHeader), in);
		byte[] payload = in.bytes();
		byte[] signature = in.bytes();
		in.end();
		return new Parsed(keys.suite(), keys.keyId(), payload, toBeSigned(protectedHeader, payload), signature);
	}

	/**
	 * Reads algorithm and key identifier from the protected and unprotected headers.
	 *
	 * @param prot protected-header reader
	 * @param unprot unprotected-header reader
	 * @return a partial {@link Parsed} carrying suite and key id
	 * @throws PqcException if required headers are missing or unknown labels appear
	 */
	private static Parsed parseCoseHeaders(Reader prot, Reader unprot) {
		long count = prot.head(5);
		if (count < 1 || count > 2) {
			throw new PqcException(INVALID_SIGNATURE_OBJECT);
		}
		PqcSuite suite = null;
		byte[] keyId = null;
		for (int i = 0; i < count; i++) {
			long label = prot.integer();
			if (label == 1 && suite == null) {
				suite = PqcSuite.fromCoseId(prot.integer());
			} else if (label == 4 && keyId == null) {
				keyId = requireLength(prot.bytes(), Envelope.KEY_ID_LENGTH, INVALID_SIGNATURE_OBJECT);
			} else {
				throw new PqcException(INVALID_SIGNATURE_OBJECT);
			}
		}
		prot.end();
		long extra = unprot.head(5);
		if (extra == 1 && keyId == null && unprot.integer() == 4) {
			keyId = requireLength(unprot.bytes(), Envelope.KEY_ID_LENGTH, INVALID_SIGNATURE_OBJECT);
		} else if (extra != 0) {
			throw new PqcException(INVALID_SIGNATURE_OBJECT);
		}
		if (suite == null || keyId == null) {
			throw new PqcException(INVALID_SIGNATURE_OBJECT);
		}
		return new Parsed(suite, keyId, null, null, null);
	}

	/** Deterministic-CBOR writer for the few shapes used here. */
	private static final class Cbor {
		/** Accumulated encoding. */
		private final ByteArrayOutputStream out = new ByteArrayOutputStream();

		/**
		 * Writes a CBOR head in shortest form.
		 *
		 * @param major CBOR major type
		 * @param value argument
		 * @return this writer
		 */
		Cbor head(int major, long value) {
			int m = major << 5;
			if (value < 24) {
				out.write(m | (int) value);
			} else {
				int size = value < 256 ? 1 : value < 65536 ? 2 : value < (1L << 32) ? 4 : 8;
				out.write(m | (size == 1 ? 24 : size == 2 ? 25 : size == 4 ? 26 : 27));
				for (int i = size - 1; i >= 0; i--) {
					out.write((int) (value >>> (8 * i)) & 0xff);
				}
			}
			return this;
		}

		/**
		 * Writes a CBOR integer.
		 *
		 * @param v value
		 * @return this writer
		 */
		Cbor integer(long v) {
			return v >= 0 ? head(0, v) : head(1, -1 - v);
		}

		/**
		 * Writes a CBOR byte string.
		 *
		 * @param b bytes
		 * @return this writer
		 */
		Cbor bytes(byte[] b) {
			return head(2, b.length).raw(b);
		}

		/**
		 * Writes raw bytes without a CBOR head.
		 *
		 * @param b bytes
		 * @return this writer
		 */
		Cbor raw(byte[] b) {
			out.writeBytes(b);
			return this;
		}

		/**
		 * @return the encoded bytes
		 */
		byte[] out() {
			return out.toByteArray();
		}
	}

	/** Strict CBOR reader: definite lengths and shortest-form integers only. */
	private static final class Reader {
		/** Remaining input. */
		private final ByteBuffer in;

		/**
		 * @param data CBOR bytes
		 */
		Reader(byte[] data) {
			in = ByteBuffer.wrap(data);
		}

		/**
		 * @return a malformed-object exception
		 */
		private static PqcException bad() {
			return new PqcException(INVALID_SIGNATURE_OBJECT);
		}

		/**
		 * @return the major type of the next item without consuming it
		 */
		int peekMajor() {
			if (!in.hasRemaining()) {
				throw bad();
			}
			return (in.get(in.position()) & 0xff) >> 5;
		}

		/**
		 * @return the next input byte
		 */
		private int octet() {
			if (!in.hasRemaining()) {
				throw bad();
			}
			return in.get() & 0xff;
		}

		/**
		 * Reads a head of the expected major type.
		 *
		 * @param major expected major type
		 * @return the head argument
		 */
		long head(int major) {
			int initial = octet();
			if (initial >> 5 != major) {
				throw bad();
			}
			int info = initial & 0x1f;
			if (info < 24) {
				return info;
			}
			if (info > 27) {
				throw bad();
			}
			int size = 1 << (info - 24);
			long value = 0;
			for (int i = 0; i < size; i++) {
				value = (value << 8) | octet();
			}
			long min = size == 1 ? 24 : 1L << (4 * size);
			if (value < min) {
				throw bad();
			}
			return value;
		}

		/**
		 * Requires the next head to equal {@code value}.
		 *
		 * @param major expected major type
		 * @param value expected argument
		 */
		void expect(int major, long value) {
			if (head(major) != value) {
				throw bad();
			}
		}

		/**
		 * @return the next CBOR integer
		 */
		long integer() {
			int major = peekMajor();
			if (major > 1) {
				throw bad();
			}
			long v = head(major);
			return major == 0 ? v : -1 - v;
		}

		/**
		 * @return the next CBOR byte string
		 */
		byte[] bytes() {
			long length = head(2);
			if (length > in.remaining()) {
				throw bad();
			}
			byte[] b = new byte[(int) length];
			in.get(b);
			return b;
		}

		/**
		 * Requires that no unread bytes remain.
		 */
		void end() {
			if (in.hasRemaining()) {
				throw bad();
			}
		}
	}
}
