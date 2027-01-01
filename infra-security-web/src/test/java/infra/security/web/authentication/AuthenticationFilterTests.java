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

package infra.security.web.authentication;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import infra.http.HttpStatus;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.AuthenticationManagerResolver;
import infra.security.authentication.BadCredentialsException;
import infra.security.authentication.NonBuildableAuthenticationToken;
import infra.security.authentication.SecurityAssertions;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.GrantedAuthority;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.context.SecurityContextImpl;
import infra.security.web.context.RequestAttributeSecurityContextRepository;
import infra.security.web.context.SecurityContextRepository;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockSession;
import infra.web.mock.api.MockHandler;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * @author Sergey Bespalov
 * @author Andrey Litvitski
 */
@ExtendWith(MockitoExtension.class)
public class AuthenticationFilterTests {

  @Mock
  private AuthenticationSuccessHandler successHandler;

  @Mock
  private AuthenticationConverter authenticationConverter;

  @Mock
  private AuthenticationManager authenticationManager;

  @Mock
  private AuthenticationFailureHandler failureHandler;

  @Mock
  private AuthenticationManagerResolver<ServerHttpExchange> authenticationManagerResolver;

  @Mock
  private RequestMatcher requestMatcher;

  private void givenResolveWillReturnAuthenticationManager() {
    given(this.authenticationManagerResolver.resolve(any())).willReturn(this.authenticationManager);
  }

  @AfterEach
  public void clearContext() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void filterWhenDefaultsAndNoAuthenticationThenContinues() throws Exception {
    AuthenticationFilter filter = new AuthenticationFilter(this.authenticationManager,
            this.authenticationConverter);
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verifyNoMoreInteractions(this.authenticationManager);
    verify(chain).doFilter(any(MockServerHttpExchange.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  @Test
  public void filterWhenAuthenticationManagerResolverDefaultsAndNoAuthenticationThenContinues() throws Exception {
    AuthenticationFilter filter = new AuthenticationFilter(this.authenticationManagerResolver,
            this.authenticationConverter);
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verifyNoMoreInteractions(this.authenticationManagerResolver);
    verify(chain).doFilter(any(MockServerHttpExchange.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  @Test
  public void filterWhenDefaultsAndAuthenticationSuccessThenContinues() throws Exception {
    Authentication authentication = new TestingAuthenticationToken("test", "this", "ROLE");
    given(this.authenticationConverter.convert(any())).willReturn(authentication);
    given(this.authenticationManager.authenticate(any())).willReturn(authentication);
    AuthenticationFilter filter = new AuthenticationFilter(this.authenticationManager,
            this.authenticationConverter);
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(this.authenticationManager).authenticate(any(Authentication.class));
    verify(chain).doFilter(any(MockServerHttpExchange.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
    assertThat(request.getAttribute(RequestAttributeSecurityContextRepository.DEFAULT_REQUEST_ATTR_NAME))
            .isNotNull();
  }

  @Test
  public void filterWhenCustomSecurityContextHolderStrategyThenUses() throws Exception {
    Authentication authentication = new TestingAuthenticationToken("test", "this", "ROLE");
    given(this.authenticationConverter.convert(any())).willReturn(authentication);
    given(this.authenticationManager.authenticate(any())).willReturn(authentication);
    AuthenticationFilter filter = new AuthenticationFilter(this.authenticationManager,
            this.authenticationConverter);
    SecurityContextHolderStrategy strategy = mock(SecurityContextHolderStrategy.class);
    given(strategy.createEmptyContext()).willReturn(new SecurityContextImpl());
    given(strategy.getContext()).willReturn(new SecurityContextImpl());
    filter.setSecurityContextHolderStrategy(strategy);
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(this.authenticationManager).authenticate(any(Authentication.class));
    verify(chain).doFilter(any(MockServerHttpExchange.class));
    verify(strategy).setContext(any());
  }

  @Test
  public void filterWhenAuthenticationManagerResolverDefaultsAndAuthenticationSuccessThenContinues()
          throws Exception {
    givenResolveWillReturnAuthenticationManager();
    Authentication authentication = new TestingAuthenticationToken("test", "this", "ROLE");
    given(this.authenticationConverter.convert(any())).willReturn(authentication);
    given(this.authenticationManager.authenticate(any())).willReturn(authentication);
    AuthenticationFilter filter = new AuthenticationFilter(this.authenticationManagerResolver,
            this.authenticationConverter);
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(this.authenticationManager).authenticate(any(Authentication.class));
    verify(chain).doFilter(any(MockServerHttpExchange.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
    assertThat(request.getAttribute(RequestAttributeSecurityContextRepository.DEFAULT_REQUEST_ATTR_NAME))
            .isNotNull();
  }

  @Test
  public void filterWhenDefaultsAndAuthenticationFailThenUnauthorized() throws Exception {
    Authentication authentication = new TestingAuthenticationToken("test", "this", "ROLE");
    given(this.authenticationConverter.convert(any())).willReturn(authentication);
    given(this.authenticationManager.authenticate(any())).willThrow(new BadCredentialsException("failed"));
    AuthenticationFilter filter = new AuthenticationFilter(this.authenticationManager,
            this.authenticationConverter);
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    assertThat(response.getStatus()).isEqualTo(HttpStatus.UNAUTHORIZED.value());
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  @Test
  public void filterWhenAuthenticationManagerResolverDefaultsAndAuthenticationFailThenUnauthorized()
          throws Exception {
    givenResolveWillReturnAuthenticationManager();
    Authentication authentication = new TestingAuthenticationToken("test", "this", "ROLE");
    given(this.authenticationConverter.convert(any())).willReturn(authentication);
    given(this.authenticationManager.authenticate(any())).willThrow(new BadCredentialsException("failed"));
    AuthenticationFilter filter = new AuthenticationFilter(this.authenticationManagerResolver,
            this.authenticationConverter);
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    assertThat(response.getStatus()).isEqualTo(HttpStatus.UNAUTHORIZED.value());
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  @Test
  public void filterWhenConvertEmptyThenOk() throws Exception {
    given(this.authenticationConverter.convert(any())).willReturn(null);
    AuthenticationFilter filter = new AuthenticationFilter(this.authenticationManagerResolver, this.authenticationConverter);
    MockRequest request = new MockRequest("GET", "/");
    FilterChain chain = mock(FilterChain.class);
    filter.doFilter(new MockServerHttpExchange(request), chain);
    verifyNoMoreInteractions(this.authenticationManagerResolver);
    verify(chain).doFilter(any(MockServerHttpExchange.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  @Test
  public void filterWhenConvertAndAuthenticationSuccessThenSuccess() throws Exception {
    givenResolveWillReturnAuthenticationManager();
    Authentication authentication = new TestingAuthenticationToken("test", "this", "ROLE_USER");
    given(this.authenticationConverter.convert(any())).willReturn(authentication);
    given(this.authenticationManager.authenticate(any())).willReturn(authentication);
    AuthenticationFilter filter = new AuthenticationFilter(this.authenticationManagerResolver,
            this.authenticationConverter);
    filter.setSuccessHandler(this.successHandler);
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(this.successHandler).onAuthenticationSuccess(any(), eq(chain), eq(authentication));
    verifyNoMoreInteractions(this.failureHandler);
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
    assertThat(request.getAttribute(RequestAttributeSecurityContextRepository.DEFAULT_REQUEST_ATTR_NAME))
            .isNotNull();
  }

  @Test
  public void filterWhenConvertAndAuthenticationEmptyThenServerError() throws Exception {
    givenResolveWillReturnAuthenticationManager();
    Authentication authentication = new TestingAuthenticationToken("test", "this", "ROLE_USER");
    given(this.authenticationConverter.convert(any())).willReturn(authentication);
    given(this.authenticationManager.authenticate(any())).willReturn(null);
    AuthenticationFilter filter = new AuthenticationFilter(this.authenticationManagerResolver, this.authenticationConverter);
    filter.setSuccessHandler(this.successHandler);
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> filter.doFilter(new MockServerHttpExchange(request, response), chain));
    verifyNoMoreInteractions(this.successHandler);
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  @Test
  public void filterWhenNotMatchAndConvertAndAuthenticationSuccessThenContinues() throws Exception {
    given(this.requestMatcher.matches(any())).willReturn(false);
    AuthenticationFilter filter = new AuthenticationFilter(this.authenticationManagerResolver,
            this.authenticationConverter);
    filter.setRequestMatcher(this.requestMatcher);
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verifyNoMoreInteractions(this.authenticationConverter, this.authenticationManagerResolver, this.successHandler);
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  // gh-7446
  @Test
  public void filterWhenSuccessfulAuthenticationThenSessionIdChanges() throws Exception {
    Authentication authentication = new TestingAuthenticationToken("test", "this", "ROLE_USER");
    given(this.authenticationConverter.convert(any())).willReturn(authentication);
    given(this.authenticationManager.authenticate(any())).willReturn(authentication);
    MockSession session = new MockSession();
    MockRequest request = new MockRequest("GET", "/");
    request.setSession(session);
    MockResponse response = new MockResponse();
    FilterChain chain = new MockFilterChain();
    String sessionId = session.getId();
    AuthenticationFilter filter = new AuthenticationFilter(this.authenticationManager,
            this.authenticationConverter);
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    assertThat(session.getId()).isNotEqualTo(sessionId);
  }

  @Test
  public void filterWhenSuccessfulAuthenticationThenNoSessionCreated() throws Exception {
    Authentication authentication = new TestingAuthenticationToken("test", "this", "ROLE_USER");
    given(this.authenticationConverter.convert(any())).willReturn(authentication);
    given(this.authenticationManager.authenticate(any())).willReturn(authentication);
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    FilterChain chain = new MockFilterChain();
    AuthenticationFilter filter = new AuthenticationFilter(this.authenticationManager,
            this.authenticationConverter);
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    assertThat(request.getSession(false)).isNull();
  }

  @Test
  public void doFilterWhenAuthenticatedThenCombinesAuthorities() throws Exception {
    String ROLE_EXISTING = "ROLE_EXISTING";
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password",
            ROLE_EXISTING);
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    given(this.authenticationConverter.convert(any())).willReturn(existingAuthn);
    given(this.authenticationManager.authenticate(any()))
            .willReturn(new TestingAuthenticationToken(existingAuthn.getName(), "password", "TEST"));
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    FilterChain chain = new MockFilterChain();
    AuthenticationFilter filter = new AuthenticationFilter(this.authenticationManager,
            this.authenticationConverter);
    filter.setMfaEnabled(true);
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    assertThat(authentication.getAuthorities()).extracting(GrantedAuthority::getAuthority)
            .containsExactlyInAnyOrder(ROLE_EXISTING, "TEST");
  }

  @Test
  public void doFilterWhenDefaultThenMfaDisabled() throws Exception {
    String ROLE_EXISTING = "ROLE_EXISTING";
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password",
            ROLE_EXISTING);
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    given(this.authenticationConverter.convert(any())).willReturn(existingAuthn);
    TestingAuthenticationToken newAuthn = new TestingAuthenticationToken(existingAuthn.getName(), "password",
            "TEST");
    given(this.authenticationManager.authenticate(any())).willReturn(newAuthn);
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    FilterChain chain = new MockFilterChain();
    AuthenticationFilter filter = new AuthenticationFilter(this.authenticationManager,
            this.authenticationConverter);
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    assertThat(authentication).isEqualTo(newAuthn);
  }

  // gh-18112
  @Test
  public void doFilterWhenDifferentPrincipalThenDoesNotCombine() throws Exception {
    String ROLE_EXISTING = "ROLE_EXISTING";
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password",
            ROLE_EXISTING);
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    given(this.authenticationConverter.convert(any())).willReturn(existingAuthn);
    TestingAuthenticationToken expected = new TestingAuthenticationToken(existingAuthn.getName() + "different",
            "password", "TEST");
    given(this.authenticationManager.authenticate(any())).willReturn(expected);
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    FilterChain chain = new MockFilterChain();
    AuthenticationFilter filter = new AuthenticationFilter(this.authenticationManager,
            this.authenticationConverter);
    filter.setMfaEnabled(true);
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    assertThat(authentication).isEqualTo(expected);
  }

  /**
   * This is critical to avoid adding duplicate GrantedAuthority instances with the
   * same' authority when the issuedAt is too old and a new instance is requested.
   */
  @Test
  public void doFilterWhenDefaultEqualsGrantedAuthorityThenNoDuplicates() throws Exception {
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password",
            new DefaultEqualsGrantedAuthority());
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    given(this.authenticationConverter.convert(any())).willReturn(existingAuthn);
    given(this.authenticationManager.authenticate(any()))
            .willReturn(new TestingAuthenticationToken("user", "password", new DefaultEqualsGrantedAuthority()));
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    FilterChain chain = new MockFilterChain();
    AuthenticationFilter filter = new AuthenticationFilter(this.authenticationManager,
            this.authenticationConverter);
    filter.setMfaEnabled(true);
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    assertThat(authentication.getAuthorities()).extracting(GrantedAuthority::getAuthority)
            .containsExactlyInAnyOrder(DefaultEqualsGrantedAuthority.AUTHORITY);
  }

  @Test
  void doFilterWhenNotOverridingToBuilderThenDoesNotMergeAuthorities() throws Exception {
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password", "FACTORONE");
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    given(this.authenticationConverter.convert(any())).willReturn(existingAuthn);
    given(this.authenticationManager.authenticate(any()))
            .willReturn(new NonBuildableAuthenticationToken("user", "password", "FACTORTWO"));
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    FilterChain chain = new MockFilterChain();
    AuthenticationFilter filter = new AuthenticationFilter(this.authenticationManager,
            this.authenticationConverter);
    filter.setMfaEnabled(true);
    filter.doFilter(new MockServerHttpExchange(request, response), chain);
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    SecurityAssertions.assertThat(authentication)
            .authorities()
            .extracting(GrantedAuthority::getAuthority)
            .containsExactly("FACTORTWO");
  }

  @Test
  public void filterWhenCustomSecurityContextRepositoryAndSuccessfulAuthenticationRepositoryUsed() throws Exception {
    SecurityContextRepository securityContextRepository = mock(SecurityContextRepository.class);
    ArgumentCaptor<SecurityContext> securityContextArg = ArgumentCaptor.forClass(SecurityContext.class);
    Authentication authentication = new TestingAuthenticationToken("test", "this", "ROLE_USER");
    given(this.authenticationConverter.convert(any())).willReturn(authentication);
    given(this.authenticationManager.authenticate(any())).willReturn(authentication);
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    FilterChain chain = new MockFilterChain();
    AuthenticationFilter filter = new AuthenticationFilter(this.authenticationManager,
            this.authenticationConverter);
    filter.setSecurityContextRepository(securityContextRepository);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    filter.doFilter(context, chain);
    verify(securityContextRepository).saveContext(securityContextArg.capture(), eq(context));
    assertThat(securityContextArg.getValue().getAuthentication()).isEqualTo(authentication);
  }

  @Test
  public void filterWhenMultipleInChainThenAllFiltered() throws Exception {
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    AuthenticationFilter filter1 = new AuthenticationFilter(this.authenticationManager,
            this.authenticationConverter);
    AuthenticationConverter converter2 = mock(AuthenticationConverter.class);
    AuthenticationFilter filter2 = new AuthenticationFilter(this.authenticationManager, converter2);
    FilterChain chain = new MockFilterChain(mock(MockHandler.class), filter1, filter2);
    chain.doFilter(new MockServerHttpExchange(request, response));
    verify(this.authenticationConverter).convert(any());
    verify(converter2).convert(any());
  }

}
