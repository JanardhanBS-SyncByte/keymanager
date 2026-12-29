package io.mosip.kernel.keymanagerservice.pqc;

import static io.mosip.kernel.keymanagerservice.pqc.crypto.PqcCryptoTest.fails;
import static org.junit.Assert.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import javax.sql.DataSource;

import org.junit.Test;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.core.env.Environment;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.mock.env.MockEnvironment;

import io.micrometer.core.instrument.MeterRegistry;
import io.mosip.kernel.core.keymanager.spi.ECKeyStore;
import io.mosip.kernel.cryptomanager.service.CryptomanagerService;
import io.mosip.kernel.cryptomanager.util.CryptomanagerUtils;
import io.mosip.kernel.keymanagerservice.helper.KeymanagerDBHelper;
import io.mosip.kernel.keymanagerservice.pqc.crypto.PqcCryptoTest;
import io.mosip.kernel.keymanagerservice.pqc.crypto.PqcException;
import io.mosip.kernel.keymanagerservice.pqc.crypto.TokenKeyStore;

public class PqcConfigTest {

	@SuppressWarnings("unchecked")
	private static <T> ObjectProvider<T> provider(T value) {
		ObjectProvider<T> p = mock(ObjectProvider.class);
		when(p.getIfAvailable()).thenReturn(value);
		return p;
	}

	private DataSource dataSource() throws Exception {
		DriverManagerDataSource ds = new DriverManagerDataSource(
				"jdbc:h2:mem:cfg" + System.nanoTime() + ";DB_CLOSE_DELAY=-1", "sa", "");
		new org.springframework.jdbc.datasource.init.ResourceDatabasePopulator(
				new org.springframework.core.io.ByteArrayResource(
						PqcServiceTest.schema().replace("keymgr.", "").getBytes())).execute(ds);
		return ds;
	}

	@Test
	public void wiresWrappedAndTokenBackends() throws Exception {
		PqcConfig config = new PqcConfig();
		PqcProperties props = config.pqcProperties(new MockEnvironment()
				.withProperty("mosip.kernel.keymanager.pqc.wrapping-key-alias", "kek")
				.withProperty("mosip.kernel.keymanager.pqc.backend", "WRAPPED"));
		assertEquals("kek", props.getWrappingKeyAlias());

		BeanFactory beans = mock(BeanFactory.class);
		when(beans.containsBean("keymanagerDataSource")).thenReturn(true);
		when(beans.getBean(eq("keymanagerDataSource"), eq(DataSource.class))).thenReturn(dataSource());
		PqcService service = config.pqcService(props, beans, provider(PqcCryptoTest.keyStore()),
				mock(KeymanagerDBHelper.class), provider(mock(CryptomanagerService.class)),
				provider(mock(CryptomanagerUtils.class)), provider(null), provider((MeterRegistry) null), 256);
		assertNotNull(service);

		fails(PqcException.Code.CONFIG_ERROR, () -> config.pqcService(props, beans, provider(PqcCryptoTest.keyStore()),
				mock(KeymanagerDBHelper.class), provider(null), provider(null), provider(null), provider(null), 128));
		fails(PqcException.Code.CONFIG_ERROR, () -> config.pqcService(props, beans, provider((ECKeyStore) null),
				mock(KeymanagerDBHelper.class), provider(null), provider(null), provider(null), provider(null), 256));

		PqcProperties token = new PqcProperties();
		token.setBackend("TOKEN");
		token.setTokenKeystoreClass(PqcCryptoTest.InMemoryToken.class.getName());
		when(beans.containsBean("keymanagerDataSource")).thenReturn(false);
		when(beans.getBean(DataSource.class)).thenReturn(dataSource());
		assertNotNull(config.pqcService(token, beans, provider(null), mock(KeymanagerDBHelper.class),
				provider(null), provider(null), provider(null), provider(null), 256));

		token.setTokenKeystoreClass("java.lang.String");
		fails(PqcException.Code.CONFIG_ERROR, () -> config.pqcService(token, beans, provider(null),
				mock(KeymanagerDBHelper.class), provider(null), provider(null), provider(null), provider(null), 256));
		token.setTokenKeystoreClass(TokenKeyStore.class.getName());
		fails(PqcException.Code.CONFIG_ERROR, () -> config.pqcService(token, beans, provider(null),
				mock(KeymanagerDBHelper.class), provider(null), provider(null), provider(null), provider(null), 256));
	}
}
