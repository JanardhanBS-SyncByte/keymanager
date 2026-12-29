\c mosip_keymgr

-- Dropping this table destroys every post-quantum key; data encrypted with them becomes unrecoverable.
-- The rollback therefore refuses to run while any key still exists.
BEGIN;

DO $$
BEGIN
	IF to_regclass('keymgr.pqc_key_store') IS NOT NULL THEN
		LOCK TABLE keymgr.pqc_key_store IN ACCESS EXCLUSIVE MODE;
		IF EXISTS (SELECT 1 FROM keymgr.pqc_key_store WHERE status_code <> 'DESTROYED') THEN
			RAISE EXCEPTION 'keymgr.pqc_key_store still holds post-quantum keys; refusing to drop it';
		END IF;
		DROP TABLE keymgr.pqc_key_store;
	END IF;
END $$;

COMMIT;
