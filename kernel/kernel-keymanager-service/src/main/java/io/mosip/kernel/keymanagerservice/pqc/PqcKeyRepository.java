package io.mosip.kernel.keymanagerservice.pqc;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import javax.sql.DataSource;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import io.mosip.kernel.keymanagerservice.pqc.crypto.Bytes;
import io.mosip.kernel.keymanagerservice.pqc.crypto.PqcException;
import io.mosip.kernel.keymanagerservice.pqc.crypto.PqcSuite;

/**
 * Plain JDBC access to {@code pqc_key_store}.
 * No transaction is held open during cryptographic operations.
 */
class PqcKeyRepository {

	/** Columns selected for every read. */
	private static final String COLUMNS = "key_id, app_id, ref_id, suite, backend, status_code, public_key, "
			+ "private_material, key_gen_dtimes, key_expire_dtimes";

	/**
	 * Maps a row to a {@link PqcKeyRecord} and rejects a row whose key id does not commit to its contents.
	 */
	private static final RowMapper<PqcKeyRecord> MAPPER = (rs, i) -> {
		String material = rs.getString("private_material");
		PqcKeyRecord r = new PqcKeyRecord(decode(rs.getString("key_id")), rs.getString("app_id"),
				rs.getString("ref_id"), PqcSuite.fromName(rs.getString("suite")), rs.getString("backend"),
				PqcKeyRecord.Status.valueOf(rs.getString("status_code")), decode(rs.getString("public_key")),
				material == null ? null : decode(material), rs.getTimestamp("key_gen_dtimes").toInstant(),
				rs.getTimestamp("key_expire_dtimes").toInstant());
		if (!java.security.MessageDigest.isEqual(r.keyId(),
				PqcKeyRecord.idFor(r.applicationId(), r.referenceId(), r.suite(), r.publicKey()))) {
			throw new PqcException(PqcException.Code.CRYPTO_FAILURE);
		}
		return r;
	};

	/** JDBC accessor. */
	private final JdbcTemplate jdbc;
	/** Short transactions that do not span cryptographic work. */
	private final TransactionTemplate tx;

	/**
	 * @param dataSource key-manager data source
	 */
	PqcKeyRepository(DataSource dataSource) {
		this.jdbc = new JdbcTemplate(dataSource);
		this.tx = new TransactionTemplate(new DataSourceTransactionManager(dataSource));
	}

	/**
	 * Decodes a stored base64url field.
	 *
	 * @param s stored encoding
	 * @return the decoded bytes
	 */
	private static byte[] decode(String s) {
		return Bytes.unb64(s, PqcException.Code.CRYPTO_FAILURE);
	}

	/**
	 * Slot occupied by the unique ACTIVE key for this record's owner and usage.
	 * At most one ACTIVE key exists per owner and usage, enforced by a unique constraint.
	 *
	 * @param r key record
	 * @return hex slot value
	 */
	private static String slot(PqcKeyRecord r) {
		return slot(r.applicationId(), r.referenceId(), r.suite().usage());
	}

	/**
	 * Computes the active slot for an owner and usage.
	 *
	 * @param app application identifier
	 * @param ref reference identifier
	 * @param usage ENCRYPT or SIGN
	 * @return hex slot value
	 */
	private static String slot(String app, String ref, PqcSuite.Usage usage) {
		return HexFormat.of().formatHex(Bytes.sha256(Bytes.frame(Bytes.utf8(app), Bytes.utf8(ref), Bytes.ascii(usage.name()))));
	}

	/**
	 * Fails startup when {@code pqc_key_store} is missing or incomplete.
	 *
	 * @throws PqcException if the schema cannot be queried
	 */
	void checkSchema() {
		try {
			jdbc.queryForList("SELECT " + COLUMNS + ", key_usage, active_slot, cr_by, upd_by, upd_dtimes"
					+ " FROM pqc_key_store WHERE 1 = 0");
		} catch (org.springframework.dao.DataAccessException e) {
			throw new PqcException(PqcException.Code.CONFIG_ERROR, e);
		}
	}

	/**
	 * Finds a key by identifier.
	 *
	 * @param keyId 32-byte key identifier
	 * @return the record, if present
	 */
	Optional<PqcKeyRecord> find(byte[] keyId) {
		return jdbc.query("SELECT " + COLUMNS + " FROM pqc_key_store WHERE key_id = ?", MAPPER, Bytes.b64(keyId))
				.stream().findFirst();
	}

	/**
	 * Finds the active key for an owner and usage.
	 *
	 * @param app application identifier
	 * @param ref reference identifier
	 * @param usage ENCRYPT or SIGN
	 * @return the active record, if present
	 */
	Optional<PqcKeyRecord> active(String app, String ref, PqcSuite.Usage usage) {
		return jdbc.query("SELECT " + COLUMNS + " FROM pqc_key_store WHERE active_slot = ?", MAPPER, slot(app, ref, usage))
				.stream().findFirst();
	}

	/**
	 * Lists every key for an owner, newest first.
	 *
	 * @param app application identifier
	 * @param ref reference identifier
	 * @return matching records
	 */
	List<PqcKeyRecord> list(String app, String ref) {
		return jdbc.query("SELECT " + COLUMNS + " FROM pqc_key_store WHERE app_id = ? AND ref_id = ? ORDER BY key_gen_dtimes DESC",
				MAPPER, app, ref);
	}

	/**
	 * Inserts {@code key} as ACTIVE, atomically retiring {@code previous} when given.
	 *
	 * @param key new active key
	 * @param previous previous active key, or {@code null}
	 * @param user authenticated user
	 * @return {@code false} when a concurrent insert won the unique slot
	 */
	boolean activate(PqcKeyRecord key, PqcKeyRecord previous, String user) {
		try {
			return Boolean.TRUE.equals(tx.execute(status -> {
				if (previous != null && !transition(previous, PqcKeyRecord.Status.RETIRED, user, true)) {
					status.setRollbackOnly();
					return false;
				}
				jdbc.update("INSERT INTO pqc_key_store (" + COLUMNS + ", key_usage, active_slot, cr_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
						Bytes.b64(key.keyId()), key.applicationId(), key.referenceId(), key.suite().suiteName(),
						key.backend(), key.status().name(), Bytes.b64(key.publicKey()), Bytes.b64(key.material()),
						Timestamp.from(key.created()), Timestamp.from(key.expires()), key.suite().usage().name(),
						slot(key), user);
				return true;
			}));
		} catch (org.springframework.dao.DuplicateKeyException e) {
			return false;
		}
	}

	/**
	 * Moves a key to {@code next} if it is still in the expected current state.
	 *
	 * @param key current record
	 * @param next target state
	 * @param user authenticated user
	 * @param keepMaterial {@code false} to erase private material
	 * @return {@code true} when exactly one row was updated
	 */
	boolean transition(PqcKeyRecord key, PqcKeyRecord.Status next, String user, boolean keepMaterial) {
		String sql = "UPDATE pqc_key_store SET status_code = ?, active_slot = NULL, upd_by = ?, upd_dtimes = ?"
				+ (keepMaterial ? "" : ", private_material = NULL") + " WHERE key_id = ? AND status_code = ?";
		return jdbc.update(sql, next.name(), user, Timestamp.from(Instant.now()), Bytes.b64(key.keyId()),
				key.status().name()) == 1;
	}

	/**
	 * Replaces sealed private material if it still matches {@code key}.
	 *
	 * @param key current record
	 * @param material new sealed material
	 * @param user authenticated user
	 * @return {@code true} when exactly one row was updated
	 */
	boolean replaceMaterial(PqcKeyRecord key, byte[] material, String user) {
		return jdbc.update("UPDATE pqc_key_store SET private_material = ?, upd_by = ?, upd_dtimes = ? WHERE key_id = ? AND private_material = ?",
				Bytes.b64(material), user, Timestamp.from(Instant.now()), Bytes.b64(key.keyId()), Bytes.b64(key.material())) == 1;
	}
}
