package io.mosip.kernel.keymanagerservice.pqc;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import javax.sql.DataSource;

import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

import io.micrometer.core.instrument.MeterRegistry;
import io.mosip.kernel.core.keymanager.spi.ECKeyStore;
import io.mosip.kernel.cryptomanager.service.CryptomanagerService;
import io.mosip.kernel.cryptomanager.util.CryptomanagerUtils;
import io.mosip.kernel.keymanagerservice.helper.KeymanagerDBHelper;
import io.mosip.kernel.keymanagerservice.pqc.crypto.*;

/**
 * Opt-in Spring wiring. Nothing in this package is active unless
 * {@code mosip.kernel.keymanager.pqc.enabled=true}.
 */
@Configuration
@ConditionalOnProperty(name = PqcConfig.PREFIX + ".enabled", havingValue = "true")
public class PqcConfig {

	/** Configuration prefix. */
	static final String PREFIX = "mosip.kernel.keymanager.pqc";
	/** Primary key-manager data source bean name. */
	private static final String DATA_SOURCE = "keymanagerDataSource";

	/**
	 * Binds {@link PqcProperties} from the environment.
	 *
	 * @param env Spring environment
	 * @return bound properties, or defaults
	 */
	@Bean("pqcProperties")
	public PqcProperties pqcProperties(Environment env) {
		return Binder.get(env).bind(PREFIX, PqcProperties.class).orElseGet(PqcProperties::new);
	}

	/**
	 * Builds the PQC service after verifying the schema and configuring backends.
	 *
	 * @param props bound properties
	 * @param beans bean factory used to resolve the data source
	 * @param keyStore optional keystore used by the wrapped backend
	 * @param dbHelper policy lookup
	 * @param legacyService optional legacy decrypt service
	 * @param legacyUtils optional legacy key unwrap helper
	 * @param tokenStore optional token adapter bean
	 * @param meters optional metrics registry
	 * @param symmetricKeyLength configured AES key length; must be 256 when wrapping is used
	 * @return the service
	 */
	@Bean
	public PqcService pqcService(PqcProperties props, BeanFactory beans, ObjectProvider<ECKeyStore> keyStore,
			KeymanagerDBHelper dbHelper, ObjectProvider<CryptomanagerService> legacyService,
			ObjectProvider<CryptomanagerUtils> legacyUtils, ObjectProvider<TokenKeyStore> tokenStore,
			ObjectProvider<MeterRegistry> meters,
			@Value("${mosip.kernel.keygenerator.symmetric-key-length:256}") int symmetricKeyLength) {
		List<PqcKeyBackend> backends = new ArrayList<>();
		if (props.getWrappingKeyAlias() != null && !props.getWrappingKeyAlias().isBlank()) {
			// HSM keys are opaque, so also enforce the configured generation length.
			if (symmetricKeyLength != 256) {
				throw new PqcException(PqcException.Code.CONFIG_ERROR, "keystore symmetric key length must be 256");
			}
			ECKeyStore store = keyStore.getIfAvailable();
			if (store == null) {
				throw new PqcException(PqcException.Code.CONFIG_ERROR, "no keystore is available");
			}
			backends.add(new KeystoreWrappedBackend(store, props.getWrappingKeyAlias()));
		}
		TokenKeyStore token = tokenStore.getIfAvailable();
		if (token == null && props.getTokenKeystoreClass() != null && !props.getTokenKeystoreClass().isBlank()) {
			try {
				token = Class.forName(props.getTokenKeystoreClass()).asSubclass(TokenKeyStore.class)
						.getDeclaredConstructor().newInstance();
			} catch (ReflectiveOperationException | ClassCastException e) {
				throw new PqcException(PqcException.Code.CONFIG_ERROR, e);
			}
		}
		if (token != null) {
			backends.add(new JceTokenBackend(token));
		}
		DataSource dataSource = beans.containsBean(DATA_SOURCE) ? beans.getBean(DATA_SOURCE, DataSource.class)
				: beans.getBean(DataSource.class);
		PqcKeyRepository repository = new PqcKeyRepository(dataSource);
		repository.checkSchema();
		CryptomanagerService service = legacyService.getIfAvailable();
		CryptomanagerUtils utils = legacyUtils.getIfAvailable();
		LegacyCrypto legacy = service != null && utils != null ? new LegacyCrypto(service, utils) : null;
		return new PqcService(props, repository, new PqcAccessControl(dbHelper), legacy, backends,
				meters.getIfAvailable(), Clock.systemUTC());
	}
}
