package io.mosip.kernel.keymanagerservice.pqc;

import java.util.Arrays;

import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

import io.mosip.kernel.cryptomanager.constant.CryptomanagerConstant;
import io.mosip.kernel.keymanagerservice.entity.KeyPolicy;
import io.mosip.kernel.keymanagerservice.helper.KeymanagerDBHelper;
import io.mosip.kernel.keymanagerservice.pqc.crypto.PqcException;

/**
 * Applies the existing {@code key_policy_def} rules, failing closed.
 */
class PqcAccessControl {

	/** Policy lookup. */
	private final KeymanagerDBHelper dbHelper;

	/**
	 * @param dbHelper policy cache
	 */
	PqcAccessControl(KeymanagerDBHelper dbHelper) {
		this.dbHelper = dbHelper;
	}

	/**
	 * Loads an active policy for {@code app}.
	 *
	 * @param app application identifier
	 * @return the active policy
	 * @throws PqcException if no active policy exists
	 */
	KeyPolicy policy(String app) {
		return dbHelper.getKeyPolicyFromCache(app).filter(KeyPolicy::isActive)
				.orElseThrow(() -> new PqcException(PqcException.Code.ACCESS_DENIED));
	}

	/**
	 * @return the authenticated user name
	 * @throws PqcException if the caller is missing, anonymous, or unnamed
	 */
	String user() {
		Authentication auth = SecurityContextHolder.getContext().getAuthentication();
		if (auth == null || !auth.isAuthenticated() || auth instanceof AnonymousAuthenticationToken
				|| auth.getName() == null) {
			throw new PqcException(PqcException.Code.ACCESS_DENIED);
		}
		return auth.getName();
	}

	/**
	 * Requires the current user to be listed in {@code access_allowed}, or the policy to be {@code NA}.
	 *
	 * @param app application identifier
	 * @throws PqcException if access is not allowed
	 */
	void requireOwner(String app) {
		String user = user();
		String allowed = policy(app).getAccessAllowed();
		if (allowed == null || allowed.isBlank()) {
			throw new PqcException(PqcException.Code.ACCESS_DENIED);
		}
		if (CryptomanagerConstant.NOT_APPLICABLE.equals(allowed)) {
			return;
		}
		if (Arrays.stream(allowed.split(",")).map(String::trim).noneMatch(user::equalsIgnoreCase)) {
			throw new PqcException(PqcException.Code.ACCESS_DENIED);
		}
	}
}
