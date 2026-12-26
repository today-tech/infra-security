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

package infra.security.web.access;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collection;
import java.util.List;
import java.util.stream.Stream;

import infra.security.access.AccessDeniedException;
import infra.security.authorization.AuthorityAuthorizationDecision;
import infra.security.authorization.AuthorizationDeniedException;
import infra.security.authorization.FactorAuthorizationDecision;
import infra.security.authorization.RequiredFactor;
import infra.security.authorization.RequiredFactorError;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.AuthorityUtils;
import infra.security.web.AuthenticationEntryPoint;
import infra.security.web.WebAttributes;
import infra.security.web.savedrequest.RequestCache;
import infra.security.web.util.matcher.RequestHeaderRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

@ExtendWith(MockitoExtension.class)
class DelegatingMissingAuthorityAccessDeniedHandlerTests {

  DelegatingMissingAuthorityAccessDeniedHandler.Builder builder;

  MockRequest request;

  MockResponse response;

  @Mock
  AuthenticationEntryPoint factorEntryPoint;

  @Mock
  AccessDeniedHandler defaultAccessDeniedHandler;

  @BeforeEach
  void setUp() {
    this.builder = DelegatingMissingAuthorityAccessDeniedHandler.builder();
    this.builder.addEntryPointFor(this.factorEntryPoint, "FACTOR");
    this.request = new MockRequest();
    this.response = new MockResponse();
  }

  @Test
  void whenKnownAuthorityThenCommences() throws Exception {
    AccessDeniedHandler accessDeniedHandler = this.builder.build();
    accessDeniedHandler.handle(new MockServerHttpExchange(request, response), missingAuthorities("FACTOR"));
    verify(this.factorEntryPoint).commence(any(), any());
  }

  @Test
  void whenUnknownAuthorityThenDefaultCommences() throws Exception {
    DelegatingMissingAuthorityAccessDeniedHandler accessDeniedHandler = this.builder.build();
    accessDeniedHandler.setDefaultAccessDeniedHandler(this.defaultAccessDeniedHandler);
    accessDeniedHandler.handle(new MockServerHttpExchange(request, response), missingAuthorities("ROLE_USER"));
    verify(this.defaultAccessDeniedHandler).handle(any(), any());
    verifyNoInteractions(this.factorEntryPoint);
  }

  @Test
  void whenNoAuthoritiesFoundThenDefaultCommences() throws Exception {
    DelegatingMissingAuthorityAccessDeniedHandler accessDeniedHandler = this.builder.build();
    accessDeniedHandler.setDefaultAccessDeniedHandler(this.defaultAccessDeniedHandler);
    accessDeniedHandler.handle(new MockServerHttpExchange(request, response), new AccessDeniedException("access denied"));
    verify(this.defaultAccessDeniedHandler).handle(any(), any());
  }

  @Test
  void whenMultipleAuthoritiesThenFirstMatchCommences() throws Exception {
    AuthenticationEntryPoint passwordEntryPoint = mock(AuthenticationEntryPoint.class);
    this.builder.addEntryPointFor(passwordEntryPoint, "PASSWORD");
    AccessDeniedHandler accessDeniedHandler = this.builder.build();
    accessDeniedHandler.handle(new MockServerHttpExchange(request, response), missingAuthorities("PASSWORD", "FACTOR"));
    verify(passwordEntryPoint).commence(any(), any());
    accessDeniedHandler.handle(new MockServerHttpExchange(request, response), missingAuthorities("FACTOR", "PASSWORD"));
    verify(this.factorEntryPoint).commence(any(), any());
  }

  @Test
  void whenCustomRequestCacheThenUses() throws Exception {
    RequestCache requestCache = mock(RequestCache.class);
    DelegatingMissingAuthorityAccessDeniedHandler accessDeniedHandler = this.builder.build();
    accessDeniedHandler.setRequestCache(requestCache);
    accessDeniedHandler.handle(new MockServerHttpExchange(request, response), missingAuthorities("FACTOR"));
    verify(requestCache).saveRequest(any());
    verify(this.factorEntryPoint).commence(any(), any());
  }

  @Test
  void whenKnownAuthorityButNoRequestMatchThenCommences() throws Exception {
    AuthenticationEntryPoint passwordEntryPoint = mock(AuthenticationEntryPoint.class);
    RequestMatcher xhr = new RequestHeaderRequestMatcher("X-Requested-With");
    this.builder.addEntryPointFor((ep) -> ep.addEntryPointFor(passwordEntryPoint, xhr), "PASSWORD");
    AccessDeniedHandler accessDeniedHandler = this.builder.build();
    accessDeniedHandler.handle(new MockServerHttpExchange(request, response), missingAuthorities("PASSWORD"));
    verify(passwordEntryPoint).commence(any(), any());
  }

  @Test
  void whenMultipleEntryPointsThenFirstRequestMatchCommences() throws Exception {
    AuthenticationEntryPoint basicPasswordEntryPoint = mock(AuthenticationEntryPoint.class);
    AuthenticationEntryPoint formPasswordEntryPoint = mock(AuthenticationEntryPoint.class);
    RequestMatcher xhr = new RequestHeaderRequestMatcher("X-Requested-With");
    this.builder.addEntryPointFor(
            (ep) -> ep.addEntryPointFor(basicPasswordEntryPoint, xhr).defaultEntryPoint(formPasswordEntryPoint),
            "PASSWORD");
    AccessDeniedHandler accessDeniedHandler = this.builder.build();
    accessDeniedHandler.handle(new MockServerHttpExchange(request, response), missingAuthorities("PASSWORD"));
    verify(formPasswordEntryPoint).commence(any(), any());
    MockRequest request = new MockRequest();
    request.addHeader("X-Requested-With", "XmlHttpRequest");
    accessDeniedHandler.handle(new MockServerHttpExchange(request, this.response), missingAuthorities("PASSWORD"));
    verify(basicPasswordEntryPoint).commence(any(), any());
  }

  // gh-18000
  @Test
  void whenMultipleFactorErrorsThenPropagatesAll() throws Exception {
    AccessDeniedHandler accessDeniedHandler = this.builder.build();
    accessDeniedHandler.handle(new MockServerHttpExchange(request, response), missingFactors("FACTOR", "PASSWORD"));
    verify(this.factorEntryPoint).commence(any(), any());
    Object attribute = this.request.getAttribute(WebAttributes.REQUIRED_FACTOR_ERRORS);
    assertThat(attribute).isInstanceOf(Collection.class);
    assertThat((Collection<?>) attribute).hasSize(2);
  }

  AuthorizationDeniedException missingAuthorities(String... authorities) {
    Collection<GrantedAuthority> granted = AuthorityUtils.createAuthorityList(authorities);
    AuthorityAuthorizationDecision decision = new AuthorityAuthorizationDecision(false, granted);
    return new AuthorizationDeniedException("access denied", decision);
  }

  AuthorizationDeniedException missingFactors(String... factors) {
    List<RequiredFactorError> errors = Stream.of(factors)
            .map((f) -> RequiredFactorError.createMissing(RequiredFactor.withAuthority(f).build()))
            .toList();
    FactorAuthorizationDecision decision = new FactorAuthorizationDecision(errors);
    return new AuthorizationDeniedException("access denied", decision);
  }

}
