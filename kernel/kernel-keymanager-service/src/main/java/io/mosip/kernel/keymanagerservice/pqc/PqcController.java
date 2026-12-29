
package io.mosip.kernel.keymanagerservice.pqc;

import java.util.List;
import java.util.Map;
import java.util.function.Function;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import io.mosip.kernel.core.http.RequestWrapper;
import io.mosip.kernel.core.http.ResponseFilter;
import io.mosip.kernel.core.http.ResponseWrapper;
import io.mosip.kernel.keymanagerservice.pqc.PqcDtos.*;
import io.mosip.kernel.keymanagerservice.pqc.crypto.PqcException;
import jakarta.validation.Valid;

/**
 * REST endpoints for post-quantum keys. Every endpoint requires one of the configured roles.
 * An empty role list denies everyone.
 */
@RestController
@ConditionalOnProperty(name = PqcConfig.PREFIX + ".enabled", havingValue = "true")
@RequestMapping(value = "/pqc", produces = "application/json")
public class PqcController {

	/** Business logic. */
	private final PqcService service;
	/** Role lists. */
	private final PqcProperties props;

	/**
	 * @param service PQC service
	 * @param props role configuration
	 */
	public PqcController(PqcService service, PqcProperties props) {
		this.service = service;
		this.props = props;
	}

	/**
	 * Authenticates the caller against {@code roles} and wraps the operation result.
	 * Checked again here so that access stays closed even where method security is switched off.
	 *
	 * @param roles allowed roles, with or without the {@code ROLE_} prefix
	 * @param request MOSIP request wrapper
	 * @param op operation to run
	 * @param <Q> request type
	 * @param <T> response type
	 * @return wrapped response
	 */
	private static <Q, T> ResponseWrapper<T> handle(List<String> roles, RequestWrapper<Q> request, Function<Q, T> op) {
		// Checked again here so that access stays closed even where method security is switched off.
		Authentication auth = SecurityContextHolder.getContext().getAuthentication();
		if (auth == null || !auth.isAuthenticated() || auth instanceof AnonymousAuthenticationToken || roles == null
				|| auth.getAuthorities().stream().noneMatch(a -> roles.stream().anyMatch(role -> role != null
						&& !role.isBlank() && (role.startsWith("ROLE_") ? role : "ROLE_" + role).equals(a.getAuthority())))) {
			throw new PqcException(PqcException.Code.ACCESS_DENIED);
		}
		ResponseWrapper<T> response = new ResponseWrapper<>();
		response.setResponse(op.apply(request.getRequest()));
		return response;
	}

	/**
	 * Creates the first active key for an owner and usage.
	 *
	 * @param r generate request
	 * @return public key metadata
	 */
	@ResponseFilter
	@PreAuthorize("hasAnyRole(@pqcProperties.getAdminRoles())")
	@PostMapping("/keys/generate")
	public ResponseWrapper<KeyInfo> generate(@RequestBody @Valid RequestWrapper<KeyRequest> r) {
		return handle(props.getAdminRoles(), r, q -> service.generate(q, false));
	}

	/**
	 * Retires the active key and creates a replacement.
	 *
	 * @param r rotate request
	 * @return the new key
	 */
	@ResponseFilter
	@PreAuthorize("hasAnyRole(@pqcProperties.getAdminRoles())")
	@PostMapping("/keys/rotate")
	public ResponseWrapper<KeyInfo> rotate(@RequestBody @Valid RequestWrapper<KeyRequest> r) {
		return handle(props.getAdminRoles(), r, q -> service.generate(q, true));
	}

	/**
	 * Lists every key for an owner.
	 *
	 * @param r owner request
	 * @return key metadata, newest first
	 */
	@ResponseFilter
	@PreAuthorize("hasAnyRole(@pqcProperties.getAdminRoles())")
	@PostMapping("/keys/list")
	public ResponseWrapper<List<KeyInfo>> list(@RequestBody @Valid RequestWrapper<KeyRequest> r) {
		return handle(props.getAdminRoles(), r, q -> service.list(q));
	}

	/**
	 * Retires an active key so it can decrypt or verify but not encrypt or sign.
	 *
	 * @param r key identifier
	 * @return updated metadata
	 */
	@ResponseFilter
	@PreAuthorize("hasAnyRole(@pqcProperties.getAdminRoles())")
	@PostMapping("/keys/retire")
	public ResponseWrapper<KeyInfo> retire(@RequestBody @Valid RequestWrapper<KeyIdRequest> r) {
		return handle(props.getAdminRoles(), r, q -> service.retire(q));
	}

	/**
	 * Revokes a key so it can no longer be used.
	 *
	 * @param r key identifier
	 * @return updated metadata
	 */
	@ResponseFilter
	@PreAuthorize("hasAnyRole(@pqcProperties.getAdminRoles())")
	@PostMapping("/keys/revoke")
	public ResponseWrapper<KeyInfo> revoke(@RequestBody @Valid RequestWrapper<KeyIdRequest> r) {
		return handle(props.getAdminRoles(), r, q -> service.revoke(q));
	}

	/**
	 * Erases private material of a retired or revoked key.
	 *
	 * @param r key identifier
	 * @return updated metadata
	 */
	@ResponseFilter
	@PreAuthorize("hasAnyRole(@pqcProperties.getAdminRoles())")
	@PostMapping("/keys/destroy")
	public ResponseWrapper<KeyInfo> destroy(@RequestBody @Valid RequestWrapper<KeyIdRequest> r) {
		return handle(props.getAdminRoles(), r, q -> service.destroy(q));
	}

	/**
	 * Re-seals stored wrapped keys under the current wrapping key.
	 *
	 * @param r owner request
	 * @return number of keys rewritten
	 */
	@ResponseFilter
	@PreAuthorize("hasAnyRole(@pqcProperties.getAdminRoles())")
	@PostMapping("/keys/rewrap")
	public ResponseWrapper<Map<String, Integer>> rewrap(@RequestBody @Valid RequestWrapper<KeyRequest> r) {
		return handle(props.getAdminRoles(), r, q -> Map.of("rewrapped", service.rewrapStoredKeys(q)));
	}

	/**
	 * Returns the active public key for an owner and usage.
	 *
	 * @param r owner and usage
	 * @return public key metadata
	 */
	@ResponseFilter
	@PreAuthorize("hasAnyRole(@pqcProperties.getReadRoles())")
	@PostMapping("/keys/public")
	public ResponseWrapper<KeyInfo> publicKey(@RequestBody @Valid RequestWrapper<KeyRequest> r) {
		return handle(props.getReadRoles(), r, q -> service.publicKey(q));
	}

	/**
	 * Returns verifiable signing keys as AKP JWKs.
	 *
	 * @param r owner request
	 * @return JWKS
	 */
	@ResponseFilter
	@PreAuthorize("hasAnyRole(@pqcProperties.getReadRoles())")
	@PostMapping("/keys/jwks")
	public ResponseWrapper<Jwks> jwks(@RequestBody @Valid RequestWrapper<KeyRequest> r) {
		return handle(props.getReadRoles(), r, q -> service.jwks(q));
	}

	/**
	 * Encrypts under the active encryption key.
	 *
	 * @param r plaintext request
	 * @return envelope
	 */
	@ResponseFilter
	@PreAuthorize("hasAnyRole(@pqcProperties.getEncryptRoles())")
	@PostMapping("/encrypt")
	public ResponseWrapper<CryptoResponse> encrypt(@RequestBody @Valid RequestWrapper<CryptoRequest> r) {
		return handle(props.getEncryptRoles(), r, q -> service.encrypt(q));
	}

	/**
	 * Decrypts an envelope owned by the caller.
	 *
	 * @param r envelope request
	 * @return plaintext
	 */
	@ResponseFilter
	@PreAuthorize("hasAnyRole(@pqcProperties.getDecryptRoles())")
	@PostMapping("/decrypt")
	public ResponseWrapper<CryptoResponse> decrypt(@RequestBody @Valid RequestWrapper<CryptoRequest> r) {
		return handle(props.getDecryptRoles(), r, q -> service.decrypt(q));
	}

	/**
	 * Signs with the active signature key.
	 *
	 * @param r payload and format
	 * @return JWS or COSE object
	 */
	@ResponseFilter
	@PreAuthorize("hasAnyRole(@pqcProperties.getSignRoles())")
	@PostMapping("/sign")
	public ResponseWrapper<CryptoResponse> sign(@RequestBody @Valid RequestWrapper<SignRequest> r) {
		return handle(props.getSignRoles(), r, q -> service.sign(q));
	}

	/**
	 * Verifies a JWS or COSE object.
	 *
	 * @param r signed object
	 * @return verification result
	 */
	@ResponseFilter
	@PreAuthorize("hasAnyRole(@pqcProperties.getReadRoles())")
	@PostMapping("/verify")
	public ResponseWrapper<VerifyResponse> verify(@RequestBody @Valid RequestWrapper<SignRequest> r) {
		return handle(props.getReadRoles(), r, q -> service.verify(q));
	}

	/**
	 * Migrates RSA or older PQC envelopes to the active encryption key.
	 *
	 * @param r migration batch
	 * @return per-item results
	 */
	@ResponseFilter
	@PreAuthorize("hasAnyRole(@pqcProperties.getMigrateRoles())")
	@PostMapping("/migrate")
	public ResponseWrapper<MigrationResponse> migrate(@RequestBody @Valid RequestWrapper<MigrationRequest> r) {
		return handle(props.getMigrateRoles(), r, q -> service.migrate(q));
	}
}
