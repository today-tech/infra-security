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

package infra.security.config.annotation.web.builders;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.BeanCreationException;
import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.cas.web.CasAuthenticationFilter;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.SecurityFilterChain;
import infra.test.web.mock.MockMvc;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.config.annotation.EnableWebMvc;
import infra.web.filter.GenericFilterBean;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.web.servlet.util.matcher.PathPatternRequestMatcher.pathPattern;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link HttpSecurity}.
 *
 * @author Rob Winch
 * @author Joe Grandja
 */
@ExtendWith(InfraTestContextExtension.class)
public class HttpConfigurationTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  private MockMvc mockMvc;

  @Test
  public void configureWhenAddFilterUnregisteredThenThrowsBeanCreationException() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.spring.register(UnregisteredFilterConfig.class).autowire())
            .withMessageContaining("The Filter class " + UnregisteredFilter.class.getName()
                    + " does not have a registered order and cannot be added without a specified order."
                    + " Consider using addFilterBefore or addFilterAfter instead.");
  }

  @Test
  public void configureWhenAddFilterCasAuthenticationFilterThenFilterAdded() throws Exception {
    CasAuthenticationFilterConfig.CAS_AUTHENTICATION_FILTER = spy(new CasAuthenticationFilter());
    this.spring.register(CasAuthenticationFilterConfig.class).autowire();
    this.mockMvc.perform(get("/"));
    verify(CasAuthenticationFilterConfig.CAS_AUTHENTICATION_FILTER).doFilter(any(ServerHttpExchange.class), any(FilterChain.class));
  }

  @Test
  public void configureWhenConfigIsRequestMatchersJavadocThenAuthorizationApplied() throws Exception {
    this.spring.register(RequestMatcherRegistryConfigs.class).autowire();
    this.mockMvc.perform(get("/oauth/a")).andExpect(status().isUnauthorized());
    this.mockMvc.perform(get("/oauth/b")).andExpect(status().isUnauthorized());
    this.mockMvc.perform(get("/api/a")).andExpect(status().isUnauthorized());
    this.mockMvc.perform(get("/api/b")).andExpect(status().isUnauthorized());
  }

  @Configuration
  @EnableWebSecurity
  static class UnregisteredFilterConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.addFilter(new UnregisteredFilter());
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

  static class UnregisteredFilter extends GenericFilterBean {

    @Override
    public void doFilter(ServerHttpExchange request,
            FilterChain filterChain) throws Exception {
      filterChain.doFilter(request);
    }

  }

  @EnableWebSecurity
  static class CasAuthenticationFilterConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.addFilter(CAS_AUTHENTICATION_FILTER);
			// @formatter:on
      return http.build();
    }

    static CasAuthenticationFilter CAS_AUTHENTICATION_FILTER;

  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  static class RequestMatcherRegistryConfigs {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityMatchers((security) -> security
					.requestMatchers(pathPattern("/api/**"))
					.requestMatchers(pathPattern("/oauth/**")))
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().hasRole("USER"))
				.httpBasic(withDefaults());
			return http.build();
			// @formatter:on
    }

  }

}
