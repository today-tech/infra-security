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

package infra.security.config.annotation.authorization;

import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.core.Authentication;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.FactorGrantedAuthority;
import infra.security.core.context.SecurityContextHolder;
import infra.security.test.context.support.WithMockUser;
import infra.security.web.authentication.AbstractAuthenticationProcessingFilter;
import infra.security.web.authentication.AuthenticationFilter;
import infra.security.web.authentication.preauth.AbstractPreAuthenticatedProcessingFilter;
import infra.security.web.authentication.www.BasicAuthenticationConverter;
import infra.security.web.authentication.www.BasicAuthenticationFilter;
import infra.security.web.util.matcher.AnyRequestMatcher;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;
import infra.test.web.mock.request.MockMvcRequestBuilders;
import infra.web.Filter;
import infra.web.ServerHttpExchange;
import infra.web.mock.DefaultMockContext;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;

/**
 * Tests for {@link EnableMultiFactorAuthentication}.
 *
 * @author Rob Winch
 */
@ExtendWith(InfraExtension.class)
@WebAppConfiguration
@WithMockUser(authorities = FactorGrantedAuthority.PASSWORD_AUTHORITY)
public class EnableMultiFactorAuthenticationFiltersSetTests {

  @Autowired
  private AuthenticationManager manager;

  private TestingAuthenticationToken newAuthn = new TestingAuthenticationToken("user", "password", "ROLE_USER",
          FactorGrantedAuthority.OTT_AUTHORITY);

  @Test
  void preAuthenticationFilter(@Autowired AbstractAuthenticationProcessingFilter filter) throws Exception {
    assertMfaEnabled(filter);
  }

  @Test
  void authenticationFilter(@Autowired AuthenticationFilter filter) throws Exception {
    assertMfaEnabled(filter);
  }

  @Test
  void preAuthnFilter(@Autowired AbstractPreAuthenticatedProcessingFilter filter) throws Exception {
    assertMfaEnabled(filter);
  }

  @Test
  void basicAuthnFilter(@Autowired BasicAuthenticationFilter filter) throws Exception {
    assertMfaEnabled(filter);
  }

  private void assertMfaEnabled(Filter filter) throws Exception {
    given(this.manager.authenticate(any())).willReturn(this.newAuthn);
    MockRequest request = MockMvcRequestBuilders.get("/")
            .headers((headers) -> headers.setBasicAuth("u", "p"))
            .buildRequest(new DefaultMockContext());
    MockResponse response = new MockResponse();
    MockFilterChain chain = new MockFilterChain();
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    assertThat(authentication).isNotNull();
    assertThat(authentication.getAuthorities()).extracting(GrantedAuthority::getAuthority)
            .containsExactlyInAnyOrder(FactorGrantedAuthority.OTT_AUTHORITY, FactorGrantedAuthority.PASSWORD_AUTHORITY,
                    "ROLE_USER");
  }

  @EnableWebSecurity
  @Configuration
  @EnableMultiFactorAuthentication(
          authorities = { FactorGrantedAuthority.OTT_AUTHORITY, FactorGrantedAuthority.PASSWORD_AUTHORITY })
  static class Config {

    @Bean
    AuthenticationManager authenticationManager() {
      return mock(AuthenticationManager.class);
    }

    @Bean
    static AbstractAuthenticationProcessingFilter authnProcessingFilter(
            AuthenticationManager authenticationManager) {
      AbstractAuthenticationProcessingFilter result = new AbstractAuthenticationProcessingFilter(
              AnyRequestMatcher.INSTANCE, authenticationManager) {
      };
      result.setAuthenticationConverter(new BasicAuthenticationConverter());
      return result;
    }

    @Bean
    static AuthenticationFilter authenticationFilter(AuthenticationManager authenticationManager) {
      return new AuthenticationFilter(authenticationManager, new BasicAuthenticationConverter());
    }

    @Bean
    static AbstractPreAuthenticatedProcessingFilter preAuthenticatedProcessingFilter(
            AuthenticationManager authenticationManager) {
      AbstractPreAuthenticatedProcessingFilter result = new AbstractPreAuthenticatedProcessingFilter() {
        @Override
        protected @Nullable Object getPreAuthenticatedCredentials(ServerHttpExchange request) {
          return "password";
        }

        @Override
        protected @Nullable Object getPreAuthenticatedPrincipal(ServerHttpExchange request) {
          return "user";
        }
      };
      result.setRequiresAuthenticationRequestMatcher(AnyRequestMatcher.INSTANCE);
      result.setAuthenticationManager(authenticationManager);
      return result;
    }

    @Bean
    static BasicAuthenticationFilter basicAuthenticationFilter(AuthenticationManager authenticationManager) {
      return new BasicAuthenticationFilter(authenticationManager);
    }

  }

}
