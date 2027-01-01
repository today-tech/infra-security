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

package infra.security.oauth2.server.resource.web.access;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.List;

import infra.http.HttpHeaders;
import infra.security.access.AccessDeniedException;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.oauth2.jwt.TestJwts;
import infra.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import infra.security.oauth2.server.resource.authentication.TestBearerTokenAuthentications;
import infra.web.mock.MockServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;

/**
 * Tests for {@link BearerTokenAccessDeniedHandler}.
 *
 * @author Josh Cummings
 */
class BearerTokenAccessDeniedHandlerTests {

  private static final String INSUFFICIENT_SCOPE = "error=\"insufficient_scope\", "
          + "error_description=\"The request requires higher privileges than provided by the access token.\", "
          + "error_uri=\"https://tools.ietf.org/html/rfc6750#section-3.1\"";

  private final BearerTokenAccessDeniedHandler accessDeniedHandler = new BearerTokenAccessDeniedHandler();

  @AfterEach
  void clearContext() {
    SecurityContextHolder.clearContext();
  }

  @Test
  void handleWhenNoAuthenticationThenOnlyScheme() {
    this.accessDeniedHandler.setRealmName(null);
    assertForbidden("Bearer");
  }

  @Test
  void handleWhenNotOAuth2AuthenticatedAndRealmSetThenOnlySchemeAndRealm() {
    SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("user", "pass", "ROLE_USER"));
    this.accessDeniedHandler.setRealmName("test");
    assertForbidden("Bearer realm=\"test\"");
  }

  @Test
  void handleWhenTokenIsUnauthenticatedThenOnlyScheme() {
    SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(TestJwts.user()));
    assertForbidden("Bearer");
  }

  @Test
  void handleWhenOAuth2AuthenticatedThenInsufficientScope() {
    SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(TestJwts.user(), List.of()));
    assertForbidden("Bearer " + INSUFFICIENT_SCOPE);
  }

  @Test
  void handleWhenOpaqueTokenIsInConfiguredStrategyThenInsufficientScope() {
    SecurityContextHolderStrategy strategy = mock(SecurityContextHolderStrategy.class);
    var context = SecurityContextHolder.createEmptyContext();
    context.setAuthentication(TestBearerTokenAuthentications.bearer());
    given(strategy.getContext()).willReturn(context);
    this.accessDeniedHandler.setSecurityContextHolderStrategy(strategy);
    assertForbidden("Bearer " + INSUFFICIENT_SCOPE);
  }

  @Test
  void handleWhenOAuth2AuthenticatedAndRealmSetThenIncludeRealmAndInsufficientScope() {
    SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(TestJwts.user(), List.of()));
    this.accessDeniedHandler.setRealmName("test");
    assertForbidden("Bearer realm=\"test\", " + INSUFFICIENT_SCOPE);
  }

  private void assertForbidden(String expectedHeader) {
    MockServerHttpExchange exchange = new MockServerHttpExchange();
    this.accessDeniedHandler.handle(exchange, new AccessDeniedException("Denied"));
    exchange.flush();
    assertThat(exchange.getResponse().getStatus()).isEqualTo(403);
    assertThat(exchange.getResponse().getHeader(HttpHeaders.WWW_AUTHENTICATE)).isEqualTo(expectedHeader);
  }

}
