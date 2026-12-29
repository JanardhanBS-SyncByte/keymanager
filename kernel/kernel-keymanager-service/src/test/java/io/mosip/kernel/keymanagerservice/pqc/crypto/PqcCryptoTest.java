package io.mosip.kernel.keymanagerservice.pqc.crypto;

import static io.mosip.kernel.keymanagerservice.pqc.crypto.Bytes.*;
import static org.junit.Assert.*;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;
import javax.crypto.KEM;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.Test;

import com.authlete.cbor.CBORByteArray;
import com.authlete.cbor.CBORDecoder;
import com.authlete.cbor.CBORItemList;
import com.authlete.cbor.CBORPairList;
import com.authlete.cbor.CBORTaggedItem;

import io.mosip.kernel.core.keymanager.spi.ECKeyStore;

public class PqcCryptoTest {

	private static final Provider BC = new BouncyCastleProvider();

	static {
		if (Security.getProvider("BC") == null) {
			Security.addProvider(BC);
		}
	}
	private static final byte[] ID = new byte[32];
	private static final byte[] CTX = ascii("ctx");

	public static ECKeyStore keyStore() {
		ECKeyStore store = mock(ECKeyStore.class);
		Map<String, SecretKeySpec> keys = new java.util.concurrent.ConcurrentHashMap<>();
		when(store.getSymmetricKey(anyString())).thenAnswer(i -> keys.computeIfAbsent(i.getArgument(0),
				k -> new SecretKeySpec(random(new SecureRandom(), 32), "AES")));
		when(store.getKeystoreProviderName()).thenReturn("SunJCE");
		return store;
	}

	@FunctionalInterface
	public interface Checked {
		void run() throws Exception;
	}

	public static void fails(PqcException.Code code, Checked r) {
		assertEquals(code, assertThrows(PqcException.class, r::run).reason());
	}

	private static byte[] flip(byte[] a, int i) {
		byte[] c = a.clone();
		c[i] ^= 1;
		return c;
	}

	@Test
	public void allSuitesRoundTrip() {
		KeystoreWrappedBackend backend = new KeystoreWrappedBackend(keyStore(), "kek1");
		for (PqcSuite suite : PqcSuite.values()) {
			PqcKeyBackend.Generated g = backend.generate(suite, CTX);
			if (suite.usage() == PqcSuite.Usage.SIGN) {
				byte[] sig = backend.sign(suite, g.publicKey(), g.privateMaterial(), CTX, ascii("m"));
				assertTrue(Primitives.verify(suite, g.publicKey(), ascii("m"), sig));
				assertFalse(Primitives.verify(suite, g.publicKey(), ascii("n"), sig));
				assertFalse(suite.suiteName(), Arrays.equals(sig,
						backend.sign(suite, g.publicKey(), g.privateMaterial(), CTX, ascii("m"))));
				continue;
			}
			byte[] ct = Envelope.encrypt(suite, ID, g.publicKey(), ascii("secret"), ascii("aad"));
			Envelope.Header h = Envelope.parse(ct);
			Envelope.Decapsulator d = c -> backend.decapsulate(suite, g.publicKey(), g.privateMaterial(), CTX, c);
			byte[] dek = Envelope.unwrapKey(h, d);
			assertArrayEquals(ascii("secret"), Envelope.openBody(h, dek, ct, h.length(), ascii("aad"), null));
			fails(PqcException.Code.DECRYPT_FAILED, () -> Envelope.openBody(h, dek, ct, h.length(), ascii("bad"), null));
			// format, kem ciphertext, traditional ciphertext, wrapped key
			for (int i : new int[] { 7, 50, 42 + suite.outputLength() - 1, h.length() - 5 }) {
				byte[] t = flip(ct, i);
				fails(PqcException.Code.DECRYPT_FAILED, () -> Envelope.unwrapKey(Envelope.parse(t), d));
			}
			fails(PqcException.Code.DECRYPT_FAILED,
					() -> Envelope.openBody(h, dek, flip(ct, ct.length - 1), h.length(), ascii("aad"), null));
			fails(PqcException.Code.DECRYPT_FAILED, () -> Envelope.parse(slice(ct, 0, h.length() - 1)));
		}
	}

	/** Cross-checks labels, encodings and the combiner against Bouncy Castle's independent implementation. */
	@Test
	public void hybridSuitesInteroperateWithBouncyCastle() throws Exception {
		for (PqcSuite suite : PqcSuite.values()) {
			if (!suite.isHybrid()) {
				continue;
			}
			KeyPair pair = KeyPairGenerator.getInstance(suite.suiteName(), BC).generateKeyPair();
			byte[] raw = SubjectPublicKeyInfo.getInstance(pair.getPublic().getEncoded()).getPublicKeyData().getOctets();
			Primitives.Encapsulation enc = Primitives.encapsulate(suite, raw);
			KEM kem = KEM.getInstance(suite.suiteName(), BC);
			assertArrayEquals(suite.suiteName(), enc.secret(),
					kem.newDecapsulator(pair.getPrivate()).decapsulate(enc.ciphertext()).getEncoded());

			// Reverse direction.
			KEM.Encapsulated other = kem.newEncapsulator(pair.getPublic()).encapsulate();
			List<PrivateKey> parts = ((org.bouncycastle.jcajce.CompositePrivateKey) pair.getPrivate()).getPrivateKeys();
			String alg = suite.ecdh().isNist() ? "ECDH" : suite.ecdh().curve;
			byte[] ours = Primitives.decapsulate(suite, raw, other.encapsulation(), new Primitives.Components() {
				public byte[] mlkemDecapsulate(byte[] c) {
					try {
						return KEM.getInstance("ML-KEM", BC).newDecapsulator(parts.get(0)).decapsulate(c).getEncoded();
					} catch (GeneralSecurityException e) {
						throw new IllegalStateException(e);
					}
				}

				public byte[] ecdh(byte[] peer) {
					try {
						var ka = javax.crypto.KeyAgreement.getInstance(alg, BC);
						ka.init(parts.get(1));
						ka.doPhase(KeyFactory.getInstance(suite.ecdh().isNist() ? "EC" : alg, BC).generatePublic(
								new X509EncodedKeySpec(Primitives.toSpki(Primitives.publicParams(suite.ecdh(), peer)))), true);
						return ka.generateSecret();
					} catch (GeneralSecurityException e) {
						throw new IllegalStateException(e);
					}
				}
			});
			assertArrayEquals(suite.suiteName(), other.key().getEncoded(), ours);
		}
	}

	public static class InMemoryToken implements TokenKeyStore {
		public final Map<String, PrivateKey> keys = new HashMap<>();

		public Provider provider() {
			return BC;
		}

		public KeyPair generate(String alias, String algorithm) {
			try {
				KeyPairGenerator g;
				if (algorithm.startsWith("secp")) {
					g = KeyPairGenerator.getInstance("EC", BC);
					g.initialize(new ECGenParameterSpec(algorithm));
				} else {
					g = KeyPairGenerator.getInstance(algorithm, BC);
				}
				KeyPair p = g.generateKeyPair();
				keys.put(alias, p.getPrivate());
				return p;
			} catch (GeneralSecurityException e) {
				throw new IllegalStateException(e);
			}
		}

		public PrivateKey privateKey(String alias) {
			return keys.get(alias);
		}

		public void delete(String alias) {
			keys.remove(alias);
		}
	}

	/** Generation runs a self-test of each suite through the JCA interfaces. */
	@Test
	public void tokenBackendWorksForAllSuites() {
		InMemoryToken token = new InMemoryToken();
		JceTokenBackend backend = new JceTokenBackend(token);
		for (PqcSuite suite : PqcSuite.values()) {
			PqcKeyBackend.Generated g = backend.generate(suite, CTX);
			assertEquals(suite.isHybrid() ? 2 : 1, token.keys.size());
			backend.destroy(g.privateMaterial());
			assertTrue(token.keys.isEmpty());
		}
	}

	@Test
	public void sealedKeysAreBoundAndRewrappable() {
		ECKeyStore store = keyStore();
		KeystoreWrappedBackend one = new KeystoreWrappedBackend(store, "kek1");
		KeystoreWrappedBackend two = new KeystoreWrappedBackend(store, "kek2");
		PqcSuite s = PqcSuite.MLDSA_65;
		PqcKeyBackend.Generated g = one.generate(s, CTX);
		fails(PqcException.Code.CRYPTO_FAILURE, () -> one.sign(s, g.publicKey(), g.privateMaterial(), ascii("x"), ID));
		fails(PqcException.Code.CRYPTO_FAILURE, () -> one.sign(s, flip(g.publicKey(), 3), g.privateMaterial(), CTX, ID));
		byte[] moved = two.rewrap(g.privateMaterial(), g.publicKey(), CTX);
		assertTrue(new String(moved, 2, 4).equals("kek2"));
		assertTrue(Primitives.verify(s, g.publicKey(), ID, one.sign(s, g.publicKey(), moved, CTX, ID)));

		when(store.getSymmetricKey("weak")).thenReturn(new SecretKeySpec(new byte[16], "AES"));
		fails(PqcException.Code.CONFIG_ERROR, () -> new KeystoreWrappedBackend(store, "weak"));
		when(store.getSymmetricKey("none")).thenReturn(null);
		fails(PqcException.Code.CONFIG_ERROR, () -> new KeystoreWrappedBackend(store, "none"));
	}

	@Test
	public void rejectsInvalidPublicKeysAndPoints() {
		PqcSuite s = PqcSuite.MLKEM1024_ECDH_P384;
		byte[] sk = SoftwareKeys.generate(s);
		byte[] pk = SoftwareKeys.publicKey(s, sk);
		byte[] bad = pk.clone();
		bad[0] = (byte) 0xff;
		bad[1] = (byte) 0xff;
		fails(PqcException.Code.INVALID_REQUEST, () -> Primitives.encapsulate(s, bad));
		fails(PqcException.Code.INVALID_REQUEST, () -> Primitives.encapsulate(s, flip(pk, pk.length - 1)));
		byte[] ct = Primitives.encapsulate(s, pk).ciphertext();
		fails(PqcException.Code.DECRYPT_FAILED, () -> SoftwareKeys.decapsulate(s, sk, pk, flip(ct, ct.length - 1)));

		PqcSuite x = PqcSuite.MLKEM768_X25519;
		byte[] xsk = SoftwareKeys.generate(x);
		byte[] xpk = SoftwareKeys.publicKey(x, xsk);
		byte[] xct = Primitives.encapsulate(x, xpk).ciphertext();
		Arrays.fill(xct, xct.length - 32, xct.length, (byte) 0);
		fails(PqcException.Code.DECRYPT_FAILED, () -> SoftwareKeys.decapsulate(x, xsk, xpk, xct));
	}

	@Test
	public void legacyBodyFormats() {
		PqcSuite s = PqcSuite.MLKEM_768;
		byte[] sk = SoftwareKeys.generate(s);
		byte[] pk = SoftwareKeys.publicKey(s, sk);
		byte[] dek = Primitives.newKey();
		byte[] pt = ascii("legacy");
		byte[] aad = new byte[32];
		aad[0] = 7;
		byte[] iv = new byte[16];
		iv[0] = 9;
		Map<Envelope.Format, byte[][]> cases = new EnumMap<>(Envelope.Format.class);
		cases.put(Envelope.Format.LEGACY_R2, new byte[][] {
				concat(aad, Primitives.gcmEncrypt(dek, slice(aad, 0, 12), aad, pt)), null, null });
		cases.put(Envelope.Format.LEGACY_TRAILING_IV, new byte[][] {
				concat(Primitives.gcmEncrypt(dek, iv, aad, pt), iv), aad, null });
		cases.put(Envelope.Format.LEGACY_EXTERNAL_IV, new byte[][] { Primitives.gcmEncrypt(dek, iv, aad, pt), aad, iv });
		cases.forEach((f, c) -> {
			byte[] all = concat(Envelope.wrapKey(s, ID, pk, f, dek), c[0]);
			Envelope.Header h = Envelope.parse(all);
			assertEquals(f, h.format());
			byte[] k = Envelope.unwrapKey(h, ct -> SoftwareKeys.decapsulate(s, sk, pk, ct));
			assertArrayEquals(pt, Envelope.openBody(h, k, all, h.length(), c[1], c[2]));
		});
	}

	@Test
	public void strictSignedObjects() throws Exception {
		PqcSuite s = PqcSuite.MLDSA_87;
		byte[] sk = SoftwareKeys.generate(s);
		byte[] pk = SoftwareKeys.publicKey(s, sk);
		byte[] payload = new byte[70000];
		payload[5] = 1;
		java.util.function.UnaryOperator<byte[]> signer = m -> Primitives.sign(s, sk, m);
		String jws = SignedObjects.signJws(s, ID, payload, signer);
		assertTrue(SignedObjects.parseJws(jws).verify(s, pk));
		assertFalse(SignedObjects.parseJws(jws).verify(PqcSuite.MLDSA_65, pk));
		String rest = jws.substring(jws.indexOf('.'));
		String kid = "\"kid\":\"" + b64(ID) + "\"";
		fails(PqcException.Code.UNSUPPORTED_SUITE, () -> SignedObjects.parseJws(b64(ascii("{\"alg\":\"none\"," + kid + "}")) + rest));
		fails(PqcException.Code.UNSUPPORTED_SUITE, () -> SignedObjects.parseJws(b64(ascii("{\"alg\":\"ML-KEM-1024\"," + kid + "}")) + rest));
		for (String extra : new String[] { "\"alg\":\"ML-DSA-65\",", "\"crit\":[],", "\"jku\":\"x\"," }) {
			fails(PqcException.Code.INVALID_SIGNATURE_OBJECT,
					() -> SignedObjects.parseJws(b64(ascii("{" + extra + "\"alg\":\"ML-DSA-87\"," + kid + "}")) + rest));
		}
		fails(PqcException.Code.INVALID_SIGNATURE_OBJECT, () -> SignedObjects.parseJws(jws + "."));

		byte[] cose = SignedObjects.signCose(s, ID, payload, signer);
		assertTrue(SignedObjects.parseCose(cose).verify(s, pk));
		// Independent CBOR decoding.
		CBORTaggedItem tagged = (CBORTaggedItem) new CBORDecoder(cose).next();
		assertEquals(18, tagged.getTagNumber().intValue());
		CBORItemList list = (CBORItemList) tagged.getTagContent();
		assertArrayEquals(payload, ((CBORByteArray) list.getItems().get(2)).getValue());
		CBORPairList header = (CBORPairList) new CBORDecoder(((CBORByteArray) list.getItems().get(0)).getValue()).next();
		assertEquals(-50, ((Number) header.findByKey(1).getValue().parse()).intValue());
		fails(PqcException.Code.INVALID_SIGNATURE_OBJECT, () -> SignedObjects.parseCose(concat(cose, new byte[1])));
		fails(PqcException.Code.INVALID_SIGNATURE_OBJECT, () -> SignedObjects.parseCose(slice(cose, 0, 100)));
		fails(PqcException.Code.INVALID_SIGNATURE_OBJECT, () -> SignedObjects.parseCose(new byte[] { (byte) 0x98, 4 }));
	}

	@Test
	public void strictBase64() {
		assertArrayEquals(new byte[] { 1 }, unb64("AQ", PqcException.Code.INVALID_REQUEST));
		for (String bad : new String[] { "AQ==", "AR", "+/+/", "A Q" }) {
			fails(PqcException.Code.INVALID_REQUEST, () -> unb64(bad, PqcException.Code.INVALID_REQUEST));
		}
		assertEquals(48, sha384(ascii("x")).length);
		fails(PqcException.Code.INVALID_REQUEST, () -> requireLength(null, 1, PqcException.Code.INVALID_REQUEST));
		assertEquals(8, random(Bytes.newRandom(), 8).length);
	}

	@Test
	public void moreNegativePaths() {
		fails(PqcException.Code.UNSUPPORTED_SUITE, () -> PqcSuite.fromId(0));
		fails(PqcException.Code.DECRYPT_FAILED, () -> Envelope.parse(ascii("MPQCxxxx")));
		fails(PqcException.Code.INVALID_SIGNATURE_OBJECT, () -> SignedObjects.parseJws(null));
		fails(PqcException.Code.INVALID_SIGNATURE_OBJECT, () -> SignedObjects.parseJws("a.b"));
		assertFalse(Primitives.verify(PqcSuite.MLDSA_87, new byte[1], ID, ID));
		assertFalse(Envelope.isEnvelope(null));
		PqcSuite s = PqcSuite.MLKEM_1024;
		byte[] sk = SoftwareKeys.generate(s);
		byte[] pk = SoftwareKeys.publicKey(s, sk);
		byte[] dek = Primitives.newKey();
		byte[] header = Envelope.wrapKey(s, ID, pk, Envelope.Format.LEGACY_EXTERNAL_IV, dek);
		Envelope.Header h = Envelope.parse(header);
		fails(PqcException.Code.INVALID_REQUEST, () -> Envelope.openBody(h, dek, header, h.length(), null, null));
		fails(PqcException.Code.INVALID_REQUEST, () -> Envelope.wrapKey(s, new byte[1], pk, Envelope.Format.NATIVE, dek));
		KeystoreWrappedBackend backend = new KeystoreWrappedBackend(keyStore(), "kek1");
		fails(PqcException.Code.CONFIG_ERROR, () -> new KeystoreWrappedBackend(keyStore(), "bad alias"));
		PqcKeyBackend.Generated g = backend.generate(PqcSuite.MLDSA_87, CTX);
		fails(PqcException.Code.CRYPTO_FAILURE, () -> backend.sign(PqcSuite.MLDSA_87, g.publicKey(), new byte[3], CTX, ID));
		backend.destroy(g.privateMaterial());
		assertNotNull(Primitives.encapsulate(PqcSuite.MLKEM768_X25519,
				SoftwareKeys.publicKey(PqcSuite.MLKEM768_X25519, SoftwareKeys.generate(PqcSuite.MLKEM768_X25519))).toString());
		fails(PqcException.Code.CRYPTO_FAILURE, () -> SoftwareKeys.publicKey(PqcSuite.MLDSA_65, new byte[1]));
	}
}
