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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.SecurityFilterChain;
import infra.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import infra.test.web.mock.MockMvc;
import infra.web.config.annotation.EnableWebMvc;

import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;

/**
 * Tests to verify that all the functionality of &lt;port-mappings&gt; attributes is
 * present
 *
 * @author Rob Winch
 * @author Josh Cummings
 *
 */
@ExtendWith(InfraTestContextExtension.class)
public class NamespaceHttpPortMappingsTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Test
  public void portMappingWhenRequestRequiresChannelThenBehaviorMatchesNamespace() throws Exception {
    this.spring.register(HttpInterceptUrlWithPortMapperConfig.class).autowire();
    this.mvc.perform(get("http://localhost:9080/login")).andExpect(redirectedUrl("https://localhost:9443/login"));
    this.mvc.perform(get("http://localhost:9080/secured/a"))
            .andExpect(redirectedUrl("https://localhost:9443/secured/a"));
    this.mvc.perform(get("https://localhost:9443/user")).andExpect(redirectedUrl("http://localhost:9080/user"));
  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  static class HttpInterceptUrlWithPortMapperConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http, PathPatternRequestMatcher.Builder path) throws Exception {
      http
              .authorizeHttpRequests((requests) -> requests.anyRequest().hasRole("USER"))
              .portMapper((mapper) -> mapper.http(9080).mapsTo(9443))
              .redirectToHttps(channel -> {
                channel.requestMatchers(path.matcher("/login"), path.matcher("/secured/**"));
              });
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user(), PasswordEncodedUser.admin());
    }

  }

}
