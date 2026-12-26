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

package infra.security.config.annotation.web.configurers;

import infra.web.ServerHttpExchange;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.annotation.web.configuration.WebSecurityCustomizer;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.web.firewall.DefaultHttpFirewall;
import infra.security.web.firewall.FirewalledHttpContext;
import infra.security.web.firewall.HttpFirewall;
import infra.security.web.firewall.RequestRejectedException;
import infra.test.web.mock.MockMvc;

import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * Tests to verify that all the functionality of &lt;http-firewall&gt; attributes is
 * present
 *
 * @author Rob Winch
 * @author Josh Cummings
 */
@ExtendWith(InfraTestContextExtension.class)
public class NamespaceHttpFirewallTests {

	public final InfraTestContext rule = new InfraTestContext(this);

	@Autowired
	MockMvc mvc;

	@Test
	@Disabled("MockMvc uses UriComponentsBuilder::fromUriString which was changed in https://github.com/spring-projects/spring-framework/issues/32513")
	public void requestWhenPathContainsDoubleDotsThenBehaviorMatchesNamespace() throws Exception {
		this.rule.register(HttpFirewallConfig.class).autowire();
		this.mvc.perform(get("/public/../private/")).andExpect(status().isBadRequest());
	}

	@Test
	public void requestWithCustomFirewallThenBehaviorMatchesNamespace() throws Exception {
		this.rule.register(CustomHttpFirewallConfig.class).autowire();
		this.mvc.perform(get("/").param("deny", "true")).andExpect(status().isBadRequest());
	}

	@Test
	public void requestWithCustomFirewallBeanThenBehaviorMatchesNamespace() throws Exception {
		this.rule.register(CustomHttpFirewallBeanConfig.class).autowire();
		this.mvc.perform(get("/").param("deny", "true")).andExpect(status().isBadRequest());
	}

	@Configuration
	@EnableWebSecurity
	static class HttpFirewallConfig {

	}

	@Configuration
	@EnableWebSecurity
	static class CustomHttpFirewallConfig {

		@Bean
		WebSecurityCustomizer webSecurityCustomizer() {
			return (web) -> web.httpFirewall(new CustomHttpFirewall());
		}

	}

	@Configuration
	@EnableWebSecurity
	static class CustomHttpFirewallBeanConfig {

		@Bean
		HttpFirewall firewall() {
			return new CustomHttpFirewall();
		}

	}

	static class CustomHttpFirewall extends DefaultHttpFirewall {

		@Override
		public FirewalledHttpContext getFirewalledContext(ServerHttpExchange request) throws RequestRejectedException {
			if (request.getParameter("deny") != null) {
				throw new RequestRejectedException("custom rejection");
			}
			return super.getFirewalledContext(request);
		}

	}

}
