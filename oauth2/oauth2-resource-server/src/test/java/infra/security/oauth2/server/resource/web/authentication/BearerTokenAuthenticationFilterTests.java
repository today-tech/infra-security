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

package infra.security.oauth2.server.resource.web.authentication;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;
import java.util.Set;

import infra.http.HttpStatus;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.AuthenticationManagerResolver;
import infra.security.authentication.AuthenticationServiceException;
import infra.security.authentication.NonBuildableAuthenticationToken;
import infra.security.authentication.SecurityAssertions;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.context.SecurityContextImpl;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.jwt.Jwt;
import infra.security.oauth2.jwt.TestJwts;
import infra.security.oauth2.server.resource.BearerTokenError;
import infra.security.oauth2.server.resource.BearerTokenErrorCodes;
import infra.security.oauth2.server.resource.InvalidBearerTokenException;
import infra.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;
import infra.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import infra.security.oauth2.server.resource.web.BearerTokenResolver;
import infra.security.web.AuthenticationEntryPoint;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.context.RequestAttributeSecurityContextRepository;
import infra.security.web.context.SecurityContextRepository;
import infra.web.Filter;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * Tests {@link BearerTokenAuthenticationFilterTests}
 *
 * @author Josh Cummings
 */
@ExtendWith(MockitoExtension.class)
public class BearerTokenAuthenticationFilterTests {

  @Mock
  AuthenticationEntryPoint authenticationEntryPoint;

  @Mock
  AuthenticationFailureHandler authenticationFailureHandler;

  @Mock
  AuthenticationManager authenticationManager;

  @Mock
  AuthenticationManagerResolver<ServerHttpExchange> authenticationManagerResolver;

  @Mock
  BearerTokenResolver bearerTokenResolver;

  @Mock
  AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource;

  MockRequest request;

  MockResponse response;

  MockFilterChain filterChain;

  @BeforeEach
  public void httpMocks() {
    this.request = new MockRequest();
    this.response = new MockResponse();
    this.filterChain = new MockFilterChain();
  }

  @Test
  public void doFilterWhenBearerTokenPresentThenAuthenticates() throws Exception {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.bearerTokenResolver.resolve(context)).willReturn("token");
    BearerTokenAuthenticationFilter filter = addMocks(new BearerTokenAuthenticationFilter(this.authenticationManager));
    filter.doFilter(context, this.filterChain);
    ArgumentCaptor<BearerTokenAuthenticationToken> captor = ArgumentCaptor
            .forClass(BearerTokenAuthenticationToken.class);
    verify(this.authenticationManager).authenticate(captor.capture());
    assertThat(captor.getValue().getPrincipal()).isEqualTo("token");
    assertThat(this.request.getAttribute(RequestAttributeSecurityContextRepository.DEFAULT_REQUEST_ATTR_NAME))
            .isNotNull();
  }

  @Test
  public void doFilterWhenSecurityContextRepositoryThenSaves() throws Exception {
    SecurityContextRepository securityContextRepository = mock(SecurityContextRepository.class);
    String token = "token";
    given(this.bearerTokenResolver.resolve(new MockServerHttpExchange(request, response))).willReturn(token);
    TestingAuthenticationToken expectedAuthentication = new TestingAuthenticationToken("test", "password");
    given(this.authenticationManager.authenticate(any())).willReturn(expectedAuthentication);
    BearerTokenAuthenticationFilter filter = addMocks(
            new BearerTokenAuthenticationFilter(this.authenticationManager));
    filter.setSecurityContextRepository(securityContextRepository);
    filter.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    ArgumentCaptor<BearerTokenAuthenticationToken> captor = ArgumentCaptor
            .forClass(BearerTokenAuthenticationToken.class);
    verify(this.authenticationManager).authenticate(captor.capture());
    assertThat(captor.getValue().getPrincipal()).isEqualTo(token);
    ArgumentCaptor<SecurityContext> contextArg = ArgumentCaptor.forClass(SecurityContext.class);
    verify(securityContextRepository).saveContext(contextArg.capture(), eq(new MockServerHttpExchange(request, response)));
    assertThat(contextArg.getValue().getAuthentication().getName()).isEqualTo(expectedAuthentication.getName());
  }

  @Test
  public void doFilterWhenUsingAuthenticationManagerResolverThenAuthenticates() throws Exception {
    BearerTokenAuthenticationFilter filter = addMocks(
            new BearerTokenAuthenticationFilter(this.authenticationManagerResolver));
    given(this.bearerTokenResolver.resolve(new MockServerHttpExchange(request, response))).willReturn("token");
    given(this.authenticationManagerResolver.resolve(any())).willReturn(this.authenticationManager);
    TestingAuthenticationToken expectedAuthentication = new TestingAuthenticationToken("test", "password");
    given(this.authenticationManager.authenticate(any())).willReturn(expectedAuthentication);
    filter.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    ArgumentCaptor<BearerTokenAuthenticationToken> captor = ArgumentCaptor
            .forClass(BearerTokenAuthenticationToken.class);
    verify(this.authenticationManager).authenticate(captor.capture());
    assertThat(captor.getValue().getPrincipal()).isEqualTo("token");
    assertThat(this.request.getAttribute(RequestAttributeSecurityContextRepository.DEFAULT_REQUEST_ATTR_NAME))
            .isNotNull();
  }

  @Test
  public void doFilterWhenNoBearerTokenPresentThenDoesNotAuthenticate() throws Exception {
    given(this.bearerTokenResolver.resolve(new MockServerHttpExchange(request, response))).willReturn(null);
    dontAuthenticate();
  }

  @Test
  public void doFilterWhenMalformedBearerTokenThenPropagatesError() throws Exception {
    BearerTokenError error = new BearerTokenError(BearerTokenErrorCodes.INVALID_REQUEST, HttpStatus.BAD_REQUEST,
            "description", "uri");
    OAuth2AuthenticationException exception = new OAuth2AuthenticationException(error);
    given(this.bearerTokenResolver.resolve(new MockServerHttpExchange(request, response))).willThrow(exception);
    dontAuthenticate();
    verify(this.authenticationEntryPoint).commence(new MockServerHttpExchange(request, response), exception);
  }

  @Test
  public void doFilterWhenAuthenticationFailsWithDefaultHandlerThenPropagatesError()
          throws Exception {
    BearerTokenError error = new BearerTokenError(BearerTokenErrorCodes.INVALID_TOKEN, HttpStatus.UNAUTHORIZED,
            "description", "uri");
    OAuth2AuthenticationException exception = new OAuth2AuthenticationException(error);
    given(this.bearerTokenResolver.resolve(new MockServerHttpExchange(request, response))).willReturn("token");
    given(this.authenticationManager.authenticate(any(BearerTokenAuthenticationToken.class))).willThrow(exception);
    BearerTokenAuthenticationFilter filter = addMocks(
            new BearerTokenAuthenticationFilter(this.authenticationManager));
    filter.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    verify(this.authenticationEntryPoint).commence(new MockServerHttpExchange(request, response), exception);
  }

  @Test
  public void doFilterWhenAuthenticationFailsWithCustomHandlerThenPropagatesError()
          throws Exception {
    BearerTokenError error = new BearerTokenError(BearerTokenErrorCodes.INVALID_TOKEN, HttpStatus.UNAUTHORIZED,
            "description", "uri");
    OAuth2AuthenticationException exception = new OAuth2AuthenticationException(error);
    given(this.bearerTokenResolver.resolve(new MockServerHttpExchange(request, response))).willReturn("token");
    given(this.authenticationManager.authenticate(any(BearerTokenAuthenticationToken.class))).willThrow(exception);
    BearerTokenAuthenticationFilter filter = addMocks(
            new BearerTokenAuthenticationFilter(this.authenticationManager));
    filter.setAuthenticationFailureHandler(this.authenticationFailureHandler);
    filter.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    verify(this.authenticationFailureHandler).onAuthenticationFailure(new MockServerHttpExchange(request, response), exception);
  }

  @Test
  public void doFilterWhenAuthenticationServiceExceptionThenRethrows() {
    AuthenticationServiceException exception = new AuthenticationServiceException("message");
    given(this.bearerTokenResolver.resolve(new MockServerHttpExchange(request, response))).willReturn("token");
    given(this.authenticationManager.authenticate(any())).willThrow(exception);
    BearerTokenAuthenticationFilter filter = addMocks(
            new BearerTokenAuthenticationFilter(this.authenticationManager));
    assertThatExceptionOfType(AuthenticationServiceException.class)
            .isThrownBy(() -> filter.doFilter(new MockServerHttpExchange(request, response), this.filterChain));
  }

  @Test
  public void doFilterWhenCustomEntryPointAndAuthenticationErrorThenUses() throws Exception {
    AuthenticationException exception = new InvalidBearerTokenException("message");
    given(this.bearerTokenResolver.resolve(new MockServerHttpExchange(request, response))).willReturn("token");
    given(this.authenticationManager.authenticate(any())).willThrow(exception);
    BearerTokenAuthenticationFilter filter = addMocks(
            new BearerTokenAuthenticationFilter(this.authenticationManager));
    AuthenticationEntryPoint entrypoint = mock(AuthenticationEntryPoint.class);
    filter.setAuthenticationEntryPoint(entrypoint);
    filter.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    verify(entrypoint).commence(any(), any(InvalidBearerTokenException.class));
  }

  @Test
  public void doFilterWhenCustomAuthenticationDetailsSourceThenUses() throws Exception {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(this.bearerTokenResolver.resolve(context)).willReturn("token");
    BearerTokenAuthenticationFilter filter = addMocks(
            new BearerTokenAuthenticationFilter(this.authenticationManager));
    filter.doFilter(context, this.filterChain);
    verify(this.authenticationDetailsSource).buildDetails(context);
  }

  @Test
  public void doFilterWhenCustomSecurityContextHolderStrategyThenUses() throws Exception {
    given(this.bearerTokenResolver.resolve(new MockServerHttpExchange(request, response))).willReturn("token");
    BearerTokenAuthenticationFilter filter = addMocks(
            new BearerTokenAuthenticationFilter(this.authenticationManager));
    SecurityContextHolderStrategy strategy = mock(SecurityContextHolderStrategy.class);
    given(strategy.createEmptyContext()).willReturn(new SecurityContextImpl());
    given(strategy.getContext()).willReturn(new SecurityContextImpl());
    filter.setSecurityContextHolderStrategy(strategy);
    filter.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    verify(strategy).setContext(any());
  }

  @Test
  public void doFilterWhenDPoPBoundTokenDowngradedThenPropagatesError() throws Exception {
    Jwt jwt = TestJwts.jwt().claim("cnf", Collections.singletonMap("jkt", "jwk-thumbprint")).build();
    JwtAuthenticationToken authenticationResult = new JwtAuthenticationToken(jwt);
    given(this.bearerTokenResolver.resolve(new MockServerHttpExchange(request, response))).willReturn("token");
    given(this.authenticationManager.authenticate(any(BearerTokenAuthenticationToken.class)))
            .willReturn(authenticationResult);
    BearerTokenAuthenticationFilter filter = addMocks(
            new BearerTokenAuthenticationFilter(this.authenticationManager));
    filter.setAuthenticationFailureHandler(this.authenticationFailureHandler);
    filter.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    ArgumentCaptor<OAuth2AuthenticationException> exceptionCaptor = ArgumentCaptor
            .forClass(OAuth2AuthenticationException.class);
    verify(this.authenticationFailureHandler).onAuthenticationFailure(any(), exceptionCaptor.capture());
    OAuth2Error error = exceptionCaptor.getValue().getError();
    assertThat(error.getErrorCode()).isEqualTo(BearerTokenErrorCodes.INVALID_TOKEN);
    assertThat(error.getDescription()).isEqualTo("Invalid bearer token");
  }

  @Test
  public void doFilterWhenSetAuthenticationConverterAndAuthenticationDetailsSourceThenIllegalArgument(
          @Mock AuthenticationConverter authenticationConverter) {
    BearerTokenAuthenticationFilter filter = new BearerTokenAuthenticationFilter(this.authenticationManager,
            authenticationConverter);
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> filter.setAuthenticationDetailsSource(this.authenticationDetailsSource));
  }

  @Test
  public void doFilterWhenSetBearerTokenResolverAndAuthenticationConverterThenIllegalArgument(
          @Mock AuthenticationConverter authenticationConverter) {
    BearerTokenAuthenticationFilter filter = new BearerTokenAuthenticationFilter(this.authenticationManager,
            authenticationConverter);
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> filter.setBearerTokenResolver(this.bearerTokenResolver));
  }

  /**
   * This is critical to avoid adding duplicate GrantedAuthority instances with the same
   * authority when the issuedAt is too old and a new instance is requested.
   */
  @Test
  void doFilterWhenDefaultEqualsGrantedAuthorityThenNoDuplicates() throws Exception {
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password",
            new DefaultEqualsGrantedAuthority());
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    given(this.authenticationManager.authenticate(any()))
            .willReturn(new TestingAuthenticationToken("username", "password", new DefaultEqualsGrantedAuthority()));
    given(this.bearerTokenResolver.resolve(any())).willReturn("token");
    BearerTokenAuthenticationFilter filter = addMocks(
            new BearerTokenAuthenticationFilter(this.authenticationManager));
    filter.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    // @formatter:off
		SecurityAssertions.assertThat(authentication).authorities()
				.extracting(GrantedAuthority::getAuthority)
				.containsExactly(DefaultEqualsGrantedAuthority.AUTHORITY);
		// @formatter:on
  }

  @Test
  void doFilterWhenNonBuildableAuthenticationSubclassThenSkipsToBuilder() throws Exception {
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password", "FACTORONE");
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    given(this.authenticationManager.authenticate(any()))
            .willReturn(new NonBuildableAuthenticationToken("username", "password", "FACTORTWO"));
    given(this.bearerTokenResolver.resolve(any())).willReturn("token");
    BearerTokenAuthenticationFilter filter = addMocks(
            new BearerTokenAuthenticationFilter(this.authenticationManager));
    filter.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    // @formatter:off
		SecurityAssertions.assertThat(authentication).authorities()
				.extracting(GrantedAuthority::getAuthority)
				.containsExactly("FACTORTWO");
		// @formatter:on
  }

  @Test
  public void setAuthenticationEntryPointWhenNullThenThrowsException() {
    BearerTokenAuthenticationFilter filter = new BearerTokenAuthenticationFilter(this.authenticationManager);
    // @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> filter.setAuthenticationEntryPoint(null))
				.withMessageContaining("authenticationEntryPoint is required");
		// @formatter:on
  }

  @Test
  public void setBearerTokenResolverWhenNullThenThrowsException() {
    BearerTokenAuthenticationFilter filter = new BearerTokenAuthenticationFilter(this.authenticationManager);
    // @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> filter.setBearerTokenResolver(null))
				.withMessageContaining("bearerTokenResolver is required");
		// @formatter:on
  }

  @Test
  public void setAuthenticationConverterWhenNullThenThrowsException() {
    // @formatter:off
		BearerTokenAuthenticationFilter filter = new BearerTokenAuthenticationFilter(this.authenticationManager);
		assertThatIllegalArgumentException()
				.isThrownBy(() -> filter.setAuthenticationDetailsSource(null))
				.withMessageContaining("authenticationDetailsSource is required");
		// @formatter:on
  }

  @Test
  public void setConverterWhenNullThenThrowsException() {
    // @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> new BearerTokenAuthenticationFilter(this.authenticationManager, null))
				.withMessageContaining("authenticationConverter is required");
		// @formatter:on
  }

  @Test
  public void constructorWhenNullAuthenticationManagerThenThrowsException() {
    // @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> new BearerTokenAuthenticationFilter((AuthenticationManager) null))
				.withMessageContaining("authenticationManager is required");
		// @formatter:on
  }

  @Test
  public void constructorWhenNullAuthenticationManagerResolverThenThrowsException() {
    // @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> new BearerTokenAuthenticationFilter((AuthenticationManagerResolver<ServerHttpExchange>) null))
				.withMessageContaining("authenticationManagerResolver is required");
		// @formatter:on
  }

  @Test
  void authenticateWhenPreviousAuthenticationThenApplies() throws Exception {
    Authentication first = new TestingAuthenticationToken("user", "pass", "FACTOR_ONE");
    Authentication second = new TestingAuthenticationToken("user", "pass", "FACTOR_TWO");
    Filter filter = addMocks(new BearerTokenAuthenticationFilter(this.authenticationManager));
    given(this.bearerTokenResolver.resolve(new MockServerHttpExchange(request, response))).willReturn("token");
    given(this.authenticationManager.authenticate(any())).willReturn(second);

    SecurityContextHolder.getContext().setAuthentication(first);
    filter.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    Authentication result = SecurityContextHolder.getContext().getAuthentication();
    SecurityContextHolder.clearContext();

    Set<String> authorities = AuthorityUtils.authorityListToSet(result.getAuthorities());
    assertThat(authorities).containsExactlyInAnyOrder("FACTOR_ONE", "FACTOR_TWO");
  }

  private BearerTokenAuthenticationFilter addMocks(BearerTokenAuthenticationFilter filter) {
    filter.setAuthenticationEntryPoint(this.authenticationEntryPoint);
    filter.setBearerTokenResolver(this.bearerTokenResolver);
    filter.setAuthenticationDetailsSource(this.authenticationDetailsSource);
    return filter;
  }

  private void dontAuthenticate() throws Exception {
    BearerTokenAuthenticationFilter filter = addMocks(
            new BearerTokenAuthenticationFilter(this.authenticationManager));
    filter.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    verifyNoMoreInteractions(this.authenticationManager);
  }

  static final class DefaultEqualsGrantedAuthority implements GrantedAuthority {

    public static final String AUTHORITY = "CUSTOM_AUTHORITY";

    @Override
    public String getAuthority() {
      return AUTHORITY;
    }

  }

}
