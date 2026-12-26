/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.config.authentication;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.ApplicationListener;
import infra.context.ConfigurableApplicationContext;
import infra.security.authentication.AuthenticationEventPublisher;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.AuthenticationProvider;
import infra.security.authentication.DefaultAuthenticationEventPublisher;
import infra.security.authentication.ProviderManager;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.authentication.event.AbstractAuthenticationEvent;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.config.util.InMemoryXmlWebApplicationContext;
import infra.security.util.FieldUtils;
import infra.test.web.mock.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.httpBasic;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * @author Luke Taylor
 */
@ExtendWith(InfraTestContextExtension.class)
public class AuthenticationManagerBeanDefinitionParserTests {

	// @formatter:off
	private static final String CONTEXT = "<authentication-manager id='am'>"
			+ "    <authentication-provider>"
			+ "        <user-service>"
			+ "            <user name='bob' password='{noop}bobspassword' authorities='ROLE_A,ROLE_B' />"
			+ "        </user-service>"
			+ "    </authentication-provider>"
			+ "</authentication-manager>";
	// @formatter:on

	// Issue #7282
	// @formatter:off
	private static final String CONTEXT_MULTI = "<authentication-manager id='amSecondary'>"
			+ "    <authentication-provider>"
			+ "        <user-service>"
			+ "            <user name='john' password='{noop}doe' authorities='ROLE_C,ROLE_D' />"
			+ "        </user-service>"
			+ "    </authentication-provider>"
			+ "</authentication-manager>";
	// @formatter:on

	public final InfraTestContext spring = new InfraTestContext(this);

	@Test
	// SEC-1225
	public void providersAreRegisteredAsTopLevelBeans() {
		ConfigurableApplicationContext context = this.spring.context(CONTEXT).getContext();
		assertThat(context.getBeansOfType(AuthenticationProvider.class)).hasSize(1);
	}

	@Test
	public void eventPublishersAreRegisteredAsTopLevelBeans() {
		ConfigurableApplicationContext context = this.spring.context(CONTEXT).getContext();
		assertThat(context.getBeansOfType(AuthenticationEventPublisher.class)).hasSize(1);
	}

	@Test
	public void onlyOneEventPublisherIsRegisteredForMultipleAuthenticationManagers() {
		ConfigurableApplicationContext context = this.spring.context(CONTEXT + '\n' + CONTEXT_MULTI).getContext();
		assertThat(context.getBeansOfType(AuthenticationEventPublisher.class)).hasSize(1);
	}

	@Test
	// gh-8767
	public void multipleAuthenticationManagersAndDisableBeanDefinitionOverridingThenNoException() {
		InMemoryXmlWebApplicationContext xmlContext = new InMemoryXmlWebApplicationContext(
				CONTEXT + '\n' + CONTEXT_MULTI);
		xmlContext.setAllowBeanDefinitionOverriding(false);
		ConfigurableApplicationContext context = this.spring.context(xmlContext).getContext();
		assertThat(context.getBeansOfType(AuthenticationManager.class)).hasSize(2);
	}

	@Test
	public void eventsArePublishedByDefault() throws Exception {
		ConfigurableApplicationContext appContext = this.spring.context(CONTEXT).getContext();
		AuthListener listener = new AuthListener();
		appContext.addApplicationListener(listener);
		ProviderManager pm = (ProviderManager) appContext.getBeansOfType(ProviderManager.class).values().toArray()[0];
		Object eventPublisher = FieldUtils.getFieldValue(pm, "eventPublisher");
		assertThat(eventPublisher).isNotNull();
		assertThat(eventPublisher instanceof DefaultAuthenticationEventPublisher).isTrue();
		pm.authenticate(UsernamePasswordAuthenticationToken.unauthenticated("bob", "bobspassword"));
		assertThat(listener.events).hasSize(1);
	}

	@Test
	public void credentialsAreClearedByDefault() {
		ConfigurableApplicationContext appContext = this.spring.context(CONTEXT).getContext();
		ProviderManager pm = (ProviderManager) appContext.getBeansOfType(ProviderManager.class).values().toArray()[0];
		assertThat(pm.isEraseCredentialsAfterAuthentication()).isTrue();
	}

	@Test
	public void clearCredentialsPropertyIsRespected() {
		ConfigurableApplicationContext appContext = this.spring
			.context("<authentication-manager erase-credentials='false'/>")
			.getContext();
		ProviderManager pm = (ProviderManager) appContext.getBeansOfType(ProviderManager.class).values().toArray()[0];
		assertThat(pm.isEraseCredentialsAfterAuthentication()).isFalse();
	}

	@Autowired
	MockMvc mockMvc;

	@Test
	public void passwordEncoderBeanUsed() throws Exception {
		// @formatter:off
		this.spring.context("<b:bean id='passwordEncoder' class='infra.security.crypto.password.NoOpPasswordEncoder' factory-method='getInstance'/>"
				+ "<user-service>"
				+ "  <user name='user' password='password' authorities='ROLE_A,ROLE_B' />"
				+ "</user-service>"
				+ "<http>"
				+ "  <intercept-url pattern=\"/**\" access=\"authenticated\"/>"
				+ "  <http-basic />"
				+ "</http>")
				.mockMvcAfterInfraSecurityOk()
				.autowire();
		this.mockMvc.perform(get("/").with(httpBasic("user", "password")))
				.andExpect(status().isOk());
		// @formatter:on
	}

	private static class AuthListener implements ApplicationListener<AbstractAuthenticationEvent> {

		List<AbstractAuthenticationEvent> events = new ArrayList<>();

		@Override
		public void onApplicationEvent(AbstractAuthenticationEvent event) {
			this.events.add(event);
		}

	}

}
