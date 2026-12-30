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
import infra.security.config.Customizer;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.web.SecurityFilterChain;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.request.MockHttpRequestBuilder;

import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.httpBasic;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

public class BasicAuthenticationTests extends AbstractWebServerIntegrationTests {

  @Test
  public void httpBasicWhenAuthenticationRequiredAndNotAuthenticatedThen401() throws Exception {
    MockMvc mockMvc = createMockMvc(BasicConfig.class);
    // @formatter:off
		mockMvc.perform(get("/secure/index"))
				.andExpect(status().isUnauthorized());
		// @formatter:on
  }

  @Test
  public void httpBasicWhenProvidedThen200() throws Exception {
    MockMvc mockMvc = createMockMvc(BasicConfig.class);
    // @formatter:off
		MockHttpRequestBuilder request = get("/secure/index")
				.with(httpBasic("johnc", "johncspassword"));
		// @formatter:on
    mockMvc.perform(request).andExpect(status().isOk());
  }

  @Configuration(proxyBeanMethods = false)
  static class BasicConfig {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) {
      return http.authorizeHttpRequests(auth -> auth.anyRequest().hasAnyRole("DEVELOPER", "USER"))
              .httpBasic(Customizer.withDefaults())
              .build();
    }

  }

}
