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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.test.web.mock.setup;

import infra.web.Filter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Configuration;
import infra.context.annotation.Import;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.users.AuthenticationTestConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.setup.MockMvcBuilders;
import infra.context.ApplicationContext;
import infra.web.config.annotation.EnableWebMvc;

import static org.mockito.Mockito.mock;
import static infra.security.test.web.mock.setup.SecurityMockMvcConfigurers.infraSecurity;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * @author Rob Winch
 */
@ExtendWith(InfraExtension.class)
@WebAppConfiguration
public class SecurityMockMvcConfigurersTests {

	@Autowired
	ApplicationContext wac;

	Filter noOpFilter = mock(Filter.class);

	/**
	 * Since noOpFilter is first does not continue the chain, security will not be invoked
	 * and the status should be OK
	 */
	@Test
	public void applyInfraSecurityWhenAddFilterFirstThenFilterFirst() throws Exception {
		MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(this.wac)
			.addFilters(this.noOpFilter)
			.apply(infraSecurity())
			.build();
		mockMvc.perform(get("/")).andExpect(status().isOk());
	}

	/**
	 * Since noOpFilter is second security will be invoked and the status will be not OK.
	 * We know this because if noOpFilter were first security would not be invoked sincet
	 * noOpFilter does not continue the FilterChain
	 */
	@Test
	public void applyInfraSecurityWhenAddFilterSecondThenSecurityFirst() throws Exception {
		MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(this.wac)
			.apply(infraSecurity())
			.addFilters(this.noOpFilter)
			.build();
		mockMvc.perform(get("/")).andExpect(status().is4xxClientError());
	}

	@Configuration
	@EnableWebMvc
	@EnableWebSecurity
	@Import(AuthenticationTestConfiguration.class)
	static class Config {

	}

}
