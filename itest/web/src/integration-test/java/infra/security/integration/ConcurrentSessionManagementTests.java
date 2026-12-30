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

package infra.security.integration;

import org.junit.jupiter.api.Test;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.http.MediaType;
import infra.security.config.Customizer;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.web.SecurityFilterChain;
import infra.security.web.WebAttributes;
import infra.security.web.session.HttpSessionDestroyedEvent;
import infra.web.mock.MockSession;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.request.MockHttpRequestBuilder;

import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.security.test.web.mock.response.SecurityMockMvcResultMatchers.authenticated;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.CoreMatchers.containsString;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * @author Luke Taylor
 */
public class ConcurrentSessionManagementTests extends AbstractWebServerIntegrationTests {

  @Test
  public void maxConcurrentLoginsValueIsRespected() throws Exception {
    final MockSession session1 = new MockSession();
    final MockSession session2 = new MockSession();

    MockMvc mockMvc = createMockMvc(ConcurrencyConfig.class);

    // @formatter:off
		mockMvc.perform(get("/secure/index").accept(MediaType.TEXT_HTML).session(session1))
				.andExpect(status().is3xxRedirection());
		// @formatter:on

    MockHttpRequestBuilder login1 = login().session(session1);
    mockMvc.perform(login1).andExpect(authenticated().withUsername("jimi"));

    MockHttpRequestBuilder login2 = login().session(session2);
    // @formatter:off
		mockMvc.perform(login2)
				.andExpect(redirectedUrl("/login?error"));
		// @formatter:on
    Exception exception = (Exception) session2.getAttribute(WebAttributes.AUTHENTICATION_EXCEPTION);
    assertThat(exception).isNotNull();
    assertThat(exception.getMessage()).contains("Maximum sessions of 1 for this principal exceeded");

    // Now logout to kill first session
    // @formatter:off
		mockMvc.perform(post("/logout").accept(MediaType.TEXT_HTML).session(session1).with(csrf()))
				.andExpect(status().is3xxRedirection());
		this.context.publishEvent(new HttpSessionDestroyedEvent(session1));
		// @formatter:on

    // Try second session again
    login2 = login().session(session2);
    // @formatter:off
		mockMvc.perform(login2)
				.andExpect(authenticated().withUsername("jimi"));
		// @formatter:on

    // @formatter:off
		mockMvc.perform(get("/secure/index").session(session2))
				.andExpect(content().string(containsString("A Secure Page")));
		// @formatter:on
  }

  private MockHttpRequestBuilder login() {
    // @formatter:off
		return post("/login")
				.param("username", "jimi")
				.param("password", "jimispassword")
				.with(csrf());
		// @formatter:on
  }

  @Configuration(proxyBeanMethods = false)
  static class ConcurrencyConfig {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) {
      return http.authorizeHttpRequests(auth -> auth.anyRequest().hasAnyRole("DEVELOPER", "USER"))
              .formLogin(Customizer.withDefaults())
              .httpBasic(Customizer.withDefaults())
              .sessionManagement(session -> session.maximumSessions(1).maxSessionsPreventsLogin(true))
              .build();
    }

  }

}
