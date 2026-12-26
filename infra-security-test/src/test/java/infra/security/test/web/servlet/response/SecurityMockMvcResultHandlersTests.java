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

package infra.security.test.web.servlet.response;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.test.context.support.WithMockUser;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;
import infra.test.web.mock.MockMvc;
import infra.test.web.servlet.setup.MockMvcBuilders;
import infra.web.annotation.RequestMapping;
import infra.web.annotation.RestController;
import infra.context.ApplicationContext;
import infra.web.config.annotation.EnableWebMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static infra.security.test.web.servlet.response.SecurityMockMvcResultHandlers.exportTestSecurityContext;
import static infra.security.test.web.servlet.setup.SecurityMockMvcConfigurers.infraSecurity;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;

@ExtendWith(InfraExtension.class)
@ContextConfiguration(classes = SecurityMockMvcResultHandlersTests.Config.class)
@WebAppConfiguration
public class SecurityMockMvcResultHandlersTests {

	@Autowired
	private ApplicationContext context;

	private MockMvc mockMvc;

	@BeforeEach
	public void setup() {
		// @formatter:off
		this.mockMvc = MockMvcBuilders
				.webAppContextSetup(this.context)
				.apply(infraSecurity())
				.build();
		// @formatter:on
	}

	@AfterEach
	public void tearDown() {
		SecurityContextHolder.clearContext();
	}

	@Test
	@WithMockUser
	public void withTestSecurityContextCopiedToSecurityContextHolder() throws Exception {
		this.mockMvc.perform(get("/")).andDo(exportTestSecurityContext());

		Authentication authentication = SecurityContextHolder.getContext().getAuthentication();

		assertThat(authentication.getName()).isEqualTo("user");
		assertThat(authentication.getAuthorities()).hasSize(1).first().hasToString("ROLE_USER");
	}

	@Test
	@WithMockUser
	public void withTestSecurityContextNotCopiedToSecurityContextHolder() throws Exception {
		this.mockMvc.perform(get("/"));

		Authentication authentication = SecurityContextHolder.getContext().getAuthentication();

		assertThat(authentication).isNull();
	}

	@Configuration
	@EnableWebSecurity
	@EnableWebMvc
	static class Config {

		@RestController
		static class Controller {

			@RequestMapping("/")
			String ok() {
				return "ok";
			}

		}

	}

}
