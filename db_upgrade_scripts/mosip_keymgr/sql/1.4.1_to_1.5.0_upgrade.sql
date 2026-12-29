\c mosip_keymgr

BEGIN;

CREATE TABLE IF NOT EXISTS keymgr.pqc_key_store(
	key_id character varying(64) NOT NULL,
	app_id character varying(36) NOT NULL,
	ref_id character varying(128) NOT NULL,
	suite character varying(64) NOT NULL,
	key_usage character varying(16) NOT NULL,
	backend character varying(32) NOT NULL,
	status_code character varying(16) NOT NULL,
	public_key character varying NOT NULL,
	private_material character varying,
	active_slot character varying(64),
	key_gen_dtimes timestamp NOT NULL,
	key_expire_dtimes timestamp NOT NULL,
	cr_by character varying(256) NOT NULL,
	upd_by character varying(256),
	upd_dtimes timestamp,
	CONSTRAINT pk_pqcks_id PRIMARY KEY (key_id),
	CONSTRAINT uk_pqcks_slot UNIQUE (active_slot),
	CONSTRAINT ck_pqcks_status CHECK (status_code IN ('ACTIVE', 'RETIRED', 'REVOKED', 'DESTROYED')),
	CONSTRAINT ck_pqcks_slot CHECK ((status_code = 'ACTIVE' AND active_slot IS NOT NULL)
		OR (status_code <> 'ACTIVE' AND active_slot IS NULL)),
	CONSTRAINT ck_pqcks_material CHECK ((status_code = 'DESTROYED' AND private_material IS NULL)
		OR (status_code <> 'DESTROYED' AND private_material IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS idx_pqc_key_store_owner ON keymgr.pqc_key_store (app_id, ref_id, key_gen_dtimes);

COMMENT ON TABLE keymgr.pqc_key_store IS 'Post-quantum keys and their lifecycle state';
COMMENT ON COLUMN keymgr.pqc_key_store.key_id IS 'Base64url SHA-256 commitment to owner, suite and public key';
COMMENT ON COLUMN keymgr.pqc_key_store.app_id IS 'Id of the application the key belongs to';
COMMENT ON COLUMN keymgr.pqc_key_store.ref_id IS 'Reference Id of the key within the application';
COMMENT ON COLUMN keymgr.pqc_key_store.suite IS 'Algorithm suite name';
COMMENT ON COLUMN keymgr.pqc_key_store.key_usage IS 'ENCRYPT or SIGN';
COMMENT ON COLUMN keymgr.pqc_key_store.backend IS 'Backend that holds the private key';
COMMENT ON COLUMN keymgr.pqc_key_store.status_code IS 'ACTIVE, RETIRED, REVOKED or DESTROYED';
COMMENT ON COLUMN keymgr.pqc_key_store.public_key IS 'Base64url raw public key';
COMMENT ON COLUMN keymgr.pqc_key_store.private_material IS 'Sealed private key or backend handle; NULL once destroyed';
COMMENT ON COLUMN keymgr.pqc_key_store.active_slot IS 'Set only while ACTIVE; uniqueness allows one active key per owner and usage';
COMMENT ON COLUMN keymgr.pqc_key_store.key_gen_dtimes IS 'Date and time the key was generated';
COMMENT ON COLUMN keymgr.pqc_key_store.key_expire_dtimes IS 'Date and time after which the key is not used for new encryption or signing';
COMMENT ON COLUMN keymgr.pqc_key_store.cr_by IS 'ID or name of the user who create / insert record';
COMMENT ON COLUMN keymgr.pqc_key_store.upd_by IS 'ID or name of the user who update the record with new values';
COMMENT ON COLUMN keymgr.pqc_key_store.upd_dtimes IS 'Date and Timestamp when any of the fields in the record is updated with new values.';

-- Grant access in case default privileges were not in effect for the role running this script.
DO $$
BEGIN
	IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'keymgruser') THEN
		GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES ON keymgr.pqc_key_store TO keymgruser;
	END IF;
END $$;

COMMIT;
