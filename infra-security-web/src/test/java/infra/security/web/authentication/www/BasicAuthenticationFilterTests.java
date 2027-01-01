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

package infra.security.web.authentication.www;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;

import infra.http.HttpHeaders;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.BadCredentialsException;
import infra.security.authentication.NonBuildableAuthenticationToken;
import infra.security.authentication.SecurityAssertions;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.context.SecurityContextImpl;
import infra.security.test.web.CodecTestUtils;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.DefaultEqualsGrantedAuthority;
import infra.security.web.authentication.WebAuthenticationDetails;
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

import static infra.security.web.TestMockHttpRequests.get;
import static infra.security.web.util.matcher.PathPatternRequestMatcher.pathPattern;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.AdditionalMatchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * Tests {@link BasicAuthenticationFilter}.
 *
 * @author Ben Alex
 */
public class BasicAuthenticationFilterTests {

  private BasicAuthenticationFilter filter;

  private AuthenticationManager manager;

  @BeforeEach
  public void setUp() {
    SecurityContextHolder.clearContext();
    UsernamePasswordAuthenticationToken rodRequest = UsernamePasswordAuthenticationToken.unauthenticated("rod",
            "koala");
    rodRequest.setDetails(new WebAuthenticationDetails(new MockServerHttpExchange()));
    Authentication rod = UsernamePasswordAuthenticationToken.authenticated("rod", "koala",
            AuthorityUtils.createAuthorityList("ROLE_1"));
    this.manager = mock(AuthenticationManager.class);
    given(this.manager.authenticate(rodRequest)).willReturn(rod);
    given(this.manager.authenticate(not(eq(rodRequest)))).willThrow(new BadCredentialsException(""));
    this.filter = new BasicAuthenticationFilter(this.manager, new BasicAuthenticationEntryPoint());
  }

  @AfterEach
  public void clearContext() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void testFilterIgnoresRequestsContainingNoAuthorizationHeader() throws Exception {
    MockRequest request = get("/some_file.html").build();
    final MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(chain).doFilter(any(ServerHttpExchange.class));
    // Test
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  @Test
  public void testGettersSetters() {
    assertThat(this.filter.getAuthenticationManager()).isNotNull();
    assertThat(this.filter.getAuthenticationEntryPoint()).isNotNull();
  }

  @Test
  public void testInvalidBasicAuthorizationTokenIsIgnored() throws Exception {
    String token = "NOT_A_VALID_TOKEN_AS_MISSING_COLON";
    MockRequest request = get("/some_file.html").build();
    request.addHeader("Authorization", "Basic " + CodecTestUtils.encodeBase64(token));
    request.setSession(new MockSession());
    final MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(chain, never()).doFilter(any(ServerHttpExchange.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    assertThat(response.getStatus()).isEqualTo(401);
  }

  @Test
  public void invalidBase64IsIgnored() throws Exception {
    MockRequest request = get("/some_file.html").build();
    request.addHeader("Authorization", "Basic NOT_VALID_BASE64");
    request.setSession(new MockSession());
    final MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), chain);
    // The filter chain shouldn't proceed
    verify(chain, never()).doFilter(any(ServerHttpExchange.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    assertThat(response.getStatus()).isEqualTo(401);
  }

  @Test
  public void testNormalOperation() throws Exception {
    String token = "rod:koala";
    MockRequest request = get("/some_file.html").build();
    request.addHeader("Authorization", "Basic " + CodecTestUtils.encodeBase64(token));
    // Test
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    FilterChain chain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request), chain);
    verify(chain).doFilter(any(ServerHttpExchange.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
    assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("rod");
  }

  @Test
  public void testSecurityContextHolderStrategyUsed() throws Exception {
    String token = "rod:koala";
    MockRequest request = new MockRequest();
    request.addHeader("Authorization", "Basic " + CodecTestUtils.encodeBase64(token.getBytes()));
    SecurityContextHolderStrategy strategy = spy(SecurityContextHolder.getContextHolderStrategy());
    this.filter.setSecurityContextHolderStrategy(strategy);
    this.filter.doFilter(new MockServerHttpExchange(request), new MockFilterChain());
    ArgumentCaptor<SecurityContext> captor = ArgumentCaptor.forClass(SecurityContext.class);
    verify(strategy).setContext(captor.capture());
    assertThat(captor.getValue().getAuthentication()).isInstanceOf(UsernamePasswordAuthenticationToken.class);
  }

  // gh-5586
  @Test
  public void doFilterWhenSchemeLowercaseThenCaseInsensitveMatchWorks() throws Exception {
    String token = "rod:koala";
    MockRequest request = get("/some_file.html").build();
    request.addHeader("Authorization", "basic " + CodecTestUtils.encodeBase64(token));
    // Test
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    FilterChain chain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request), chain);
    verify(chain).doFilter(any(ServerHttpExchange.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
    assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("rod");
  }

  @Test
  public void doFilterWhenSchemeMixedCaseThenCaseInsensitiveMatchWorks() throws Exception {
    String token = "rod:koala";
    MockRequest request = get("/some_file.html").build();
    request.addHeader("Authorization", "BaSiC " + CodecTestUtils.encodeBase64(token));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    FilterChain chain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request), chain);
    verify(chain).doFilter(any(ServerHttpExchange.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
    assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("rod");
  }

  @Test
  public void testOtherAuthorizationSchemeIsIgnored() throws Exception {
    MockRequest request = get("/some_file.html").build();
    request.addHeader("Authorization", "SOME_OTHER_AUTHENTICATION_SCHEME");
    FilterChain chain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request), chain);
    verify(chain).doFilter(any(ServerHttpExchange.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  @Test
  public void testStartupDetectsMissingAuthenticationEntryPoint() {
    assertThatIllegalArgumentException().isThrownBy(() -> new BasicAuthenticationFilter(this.manager, null));
  }

  @Test
  public void testStartupDetectsMissingAuthenticationManager() {
    assertThatIllegalArgumentException().isThrownBy(() -> new BasicAuthenticationFilter(null));
  }

  @Test
  public void testSuccessLoginThenFailureLoginResultsInSessionLosingToken() throws Exception {
    String token = "rod:koala";
    MockRequest request = get("/some_file.html").build();
    request.addHeader("Authorization", "Basic " + CodecTestUtils.encodeBase64(token));
    final MockResponse response1 = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response1), chain);
    verify(chain).doFilter(any(ServerHttpExchange.class));
    // Test
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
    assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("rod");
    // NOW PERFORM FAILED AUTHENTICATION
    token = "otherUser:WRONG_PASSWORD";
    request = new MockRequest();
    request.addHeader("Authorization", "Basic " + CodecTestUtils.encodeBase64(token));
    final MockResponse response2 = new MockResponse();
    chain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response2), chain);
    verify(chain, never()).doFilter(any(ServerHttpExchange.class));
    // Test - the filter chain will not be invoked, as we get a 401 forbidden response
    MockResponse response = response2;
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    assertThat(response.getStatus()).isEqualTo(401);
  }

  @Test
  public void testWrongPasswordContinuesFilterChainIfIgnoreFailureIsTrue() throws Exception {
    String token = "rod:WRONG_PASSWORD";
    MockRequest request = get("/some_file.html").build();
    request.addHeader("Authorization", "Basic " + CodecTestUtils.encodeBase64(token));
    request.setSession(new MockSession());
    this.filter = new BasicAuthenticationFilter(this.manager);
    assertThat(this.filter.isIgnoreFailure()).isTrue();
    FilterChain chain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request), chain);
    verify(chain).doFilter(any(ServerHttpExchange.class));
    // Test - the filter chain will be invoked, as we've set ignoreFailure = true
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  @Test
  public void testWrongPasswordReturnsForbiddenIfIgnoreFailureIsFalse() throws Exception {
    String token = "rod:WRONG_PASSWORD";
    MockRequest request = get("/some_file.html").build();
    request.addHeader("Authorization", "Basic " + CodecTestUtils.encodeBase64(token));
    request.setSession(new MockSession());
    assertThat(this.filter.isIgnoreFailure()).isFalse();
    final MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), chain);
    // Test - the filter chain will not be invoked, as we get a 401 forbidden response
    verify(chain, never()).doFilter(any(ServerHttpExchange.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    assertThat(response.getStatus()).isEqualTo(401);
  }

  @Test
  public void doFilterWhenTokenAndFilterCharsetMatchDefaultThenAuthenticated() throws Exception {
    SecurityContextHolder.clearContext();
    UsernamePasswordAuthenticationToken rodRequest = UsernamePasswordAuthenticationToken.unauthenticated("rod",
            "äöü");
    rodRequest.setDetails(new WebAuthenticationDetails(new MockServerHttpExchange()));
    Authentication rod = UsernamePasswordAuthenticationToken.authenticated("rod", "äöü",
            AuthorityUtils.createAuthorityList("ROLE_1"));
    this.manager = mock(AuthenticationManager.class);
    given(this.manager.authenticate(rodRequest)).willReturn(rod);
    given(this.manager.authenticate(not(eq(rodRequest)))).willThrow(new BadCredentialsException(""));
    this.filter = new BasicAuthenticationFilter(this.manager, new BasicAuthenticationEntryPoint());
    String token = "rod:äöü";
    MockRequest request = get("/some_file.html").build();
    request.addHeader("Authorization",
            "Basic " + CodecTestUtils.encodeBase64(token.getBytes(StandardCharsets.UTF_8)));
    MockResponse response = new MockResponse();
    // Test
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    FilterChain chain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), chain);
    assertThat(response.getStatus()).isEqualTo(200);
    verify(chain).doFilter(any(ServerHttpExchange.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("rod");
    assertThat(SecurityContextHolder.getContext().getAuthentication().getCredentials()).isEqualTo("äöü");
  }

  @Test
  public void doFilterWhenTokenAndFilterCharsetMatchNonDefaultThenAuthenticated() throws Exception {
    SecurityContextHolder.clearContext();
    UsernamePasswordAuthenticationToken rodRequest = UsernamePasswordAuthenticationToken.unauthenticated("rod",
            "äöü");
    rodRequest.setDetails(new WebAuthenticationDetails(new MockServerHttpExchange()));
    Authentication rod = UsernamePasswordAuthenticationToken.authenticated("rod", "äöü",
            AuthorityUtils.createAuthorityList("ROLE_1"));
    this.manager = mock(AuthenticationManager.class);
    given(this.manager.authenticate(rodRequest)).willReturn(rod);
    given(this.manager.authenticate(not(eq(rodRequest)))).willThrow(new BadCredentialsException(""));
    this.filter = new BasicAuthenticationFilter(this.manager, new BasicAuthenticationEntryPoint());
    this.filter.setCredentialsCharset("ISO-8859-1");
    String token = "rod:äöü";
    MockRequest request = get("/some_file.html").build();
    request.addHeader("Authorization",
            "Basic " + CodecTestUtils.encodeBase64(token.getBytes(StandardCharsets.ISO_8859_1)));
    MockResponse response = new MockResponse();
    // Test
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    FilterChain chain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), chain);
    assertThat(response.getStatus()).isEqualTo(200);
    verify(chain).doFilter(any(ServerHttpExchange.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("rod");
    assertThat(SecurityContextHolder.getContext().getAuthentication().getCredentials()).isEqualTo("äöü");
    assertThat(request.getAttribute(RequestAttributeSecurityContextRepository.DEFAULT_REQUEST_ATTR_NAME))
            .isNotNull();
  }

  @Test
  public void doFilterWhenTokenAndFilterCharsetDoNotMatchThenUnauthorized() throws Exception {
    SecurityContextHolder.clearContext();
    UsernamePasswordAuthenticationToken rodRequest = UsernamePasswordAuthenticationToken.unauthenticated("rod",
            "äöü");
    rodRequest.setDetails(new WebAuthenticationDetails(new MockServerHttpExchange()));
    Authentication rod = UsernamePasswordAuthenticationToken.authenticated("rod", "äöü",
            AuthorityUtils.createAuthorityList("ROLE_1"));
    this.manager = mock(AuthenticationManager.class);
    given(this.manager.authenticate(rodRequest)).willReturn(rod);
    given(this.manager.authenticate(not(eq(rodRequest)))).willThrow(new BadCredentialsException(""));
    this.filter = new BasicAuthenticationFilter(this.manager, new BasicAuthenticationEntryPoint());
    this.filter.setCredentialsCharset("ISO-8859-1");
    String token = "rod:äöü";
    MockRequest request = get("/some_file.html").build();
    request.addHeader("Authorization",
            "Basic " + CodecTestUtils.encodeBase64(token.getBytes(StandardCharsets.UTF_8)));
    MockResponse response = new MockResponse();
    // Test
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    FilterChain chain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), chain);
    assertThat(response.getStatus()).isEqualTo(401);
    verify(chain, never()).doFilter(any(ServerHttpExchange.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
  }

  @Test
  public void requestWhenEmptyBasicAuthorizationHeaderTokenThenUnauthorized() throws Exception {
    MockRequest request = get("/some_file.html").build();
    request.addHeader("Authorization", "Basic ");
    request.setSession(new MockSession());
    final MockResponse response = new MockResponse();
    FilterChain chain = mock(FilterChain.class);
    this.filter.doFilter(new MockServerHttpExchange(request, response), chain);
    verify(chain, never()).doFilter(any(ServerHttpExchange.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    assertThat(response.getStatus()).isEqualTo(401);
  }

  @Test
  public void requestWhenSecurityContextRepository() throws Exception {
    ArgumentCaptor<SecurityContext> contextArg = ArgumentCaptor.forClass(SecurityContext.class);
    SecurityContextRepository securityContextRepository = mock(SecurityContextRepository.class);
    this.filter.setSecurityContextRepository(securityContextRepository);
    String token = "rod:koala";
    MockRequest request = get("/some_file.html").build();
    request.addHeader("Authorization", "Basic " + CodecTestUtils.encodeBase64(token));
    MockResponse response = new MockResponse();
    // Test
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    FilterChain chain = mock(FilterChain.class);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.filter.doFilter(context, chain);
    verify(chain).doFilter(any(ServerHttpExchange.class));
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
    assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("rod");
    verify(securityContextRepository).saveContext(contextArg.capture(), eq(context));
    assertThat(contextArg.getValue().getAuthentication().getName()).isEqualTo("rod");
  }

  @Test
  public void doFilterWhenUsernameDoesNotChangeThenAuthenticationIsNotRequired() throws Exception {
    SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();
    SecurityContext securityContext = securityContextHolderStrategy.createEmptyContext();
    Authentication authentication = UsernamePasswordAuthenticationToken.authenticated("rod", "koala",
            AuthorityUtils.createAuthorityList("USER"));
    securityContext.setAuthentication(authentication);
    securityContextHolderStrategy.setContext(securityContext);

    String token = "rod:koala";
    MockRequest request = new MockRequest();
    request.addHeader("Authorization", "Basic " + CodecTestUtils.encodeBase64(token));
    FilterChain filterChain = mock(FilterChain.class);
    MockResponse response = new MockResponse();
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    assertThat(response.getStatus()).isEqualTo(200);

    verify(this.manager, never()).authenticate(any(Authentication.class));
    verify(filterChain).doFilter(any(ServerHttpExchange.class));
    verifyNoMoreInteractions(this.manager, filterChain);
  }

  @Test
  public void doFilterWhenUsernameChangesThenAuthenticationIsRequired() throws Exception {
    SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();
    SecurityContext securityContext = securityContextHolderStrategy.createEmptyContext();
    Authentication authentication = UsernamePasswordAuthenticationToken.authenticated("user", "password",
            AuthorityUtils.createAuthorityList("USER"));
    securityContext.setAuthentication(authentication);
    securityContextHolderStrategy.setContext(securityContext);

    String token = "rod:koala";
    MockRequest request = new MockRequest();
    request.addHeader("Authorization", "Basic " + CodecTestUtils.encodeBase64(token));
    FilterChain filterChain = mock(FilterChain.class);
    MockResponse response = new MockResponse();
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    assertThat(response.getStatus()).isEqualTo(200);

    ArgumentCaptor<Authentication> authenticationCaptor = ArgumentCaptor.forClass(Authentication.class);
    verify(this.manager).authenticate(authenticationCaptor.capture());
    verify(filterChain).doFilter(any(ServerHttpExchange.class));
    verifyNoMoreInteractions(this.manager, filterChain);

    Authentication authenticationRequest = authenticationCaptor.getValue();
    assertThat(authenticationRequest).isInstanceOf(UsernamePasswordAuthenticationToken.class);
    assertThat(authenticationRequest.getName()).isEqualTo("rod");
  }

  @Test
  public void doFilterWhenUsernameChangesAndNotUsernamePasswordAuthenticationTokenThenAuthenticationIsRequired()
          throws Exception {
    SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();
    SecurityContext securityContext = securityContextHolderStrategy.createEmptyContext();
    Authentication authentication = new TestingAuthenticationToken("user", "password", "USER");
    securityContext.setAuthentication(authentication);
    securityContextHolderStrategy.setContext(securityContext);

    String token = "rod:koala";
    MockRequest request = new MockRequest();
    request.addHeader("Authorization", "Basic " + CodecTestUtils.encodeBase64(token));
    FilterChain filterChain = mock(FilterChain.class);
    MockResponse response = new MockResponse();
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    assertThat(response.getStatus()).isEqualTo(200);

    ArgumentCaptor<Authentication> authenticationCaptor = ArgumentCaptor.forClass(Authentication.class);
    verify(this.manager).authenticate(authenticationCaptor.capture());
    verify(filterChain).doFilter(any(ServerHttpExchange.class));
    verifyNoMoreInteractions(this.manager, filterChain);

    Authentication authenticationRequest = authenticationCaptor.getValue();
    assertThat(authenticationRequest).isInstanceOf(UsernamePasswordAuthenticationToken.class);
    assertThat(authenticationRequest.getName()).isEqualTo("rod");
  }

  @Test
  public void doFilterWhenCustomAuthenticationConverterThatIgnoresRequestThenIgnores() throws Exception {
    this.filter.setAuthenticationConverter(new TestAuthenticationConverter());
    String token = "rod:koala";
    MockRequest request = get("/ignored").build();
    request.addHeader("Authorization", "Basic " + CodecTestUtils.encodeBase64(token));
    FilterChain filterChain = mock(FilterChain.class);
    MockResponse response = new MockResponse();
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    assertThat(response.getStatus()).isEqualTo(200);

    verify(this.manager, never()).authenticate(any(Authentication.class));
    verify(filterChain).doFilter(any(ServerHttpExchange.class));
    verifyNoMoreInteractions(this.manager, filterChain);
  }

  @Test
  void doFilterWhenAuthenticatedThenCombinesAuthorities() throws Exception {
    String ROLE_EXISTING = "ROLE_EXISTING";
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password",
            ROLE_EXISTING);
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    MockRequest request = new MockRequest();
    request.addHeader(HttpHeaders.AUTHORIZATION, "Basic " + CodecTestUtils.encodeBase64("a:b"));
    MockResponse response = new MockResponse();
    AuthenticationManager manager = mock(AuthenticationManager.class);
    given(manager.authenticate(any())).willReturn(new TestingAuthenticationToken("username", "password", "TEST"));
    BasicAuthenticationFilter filter = new BasicAuthenticationFilter(manager);
    filter.setMfaEnabled(true);
    filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain());
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    assertThat(authentication.getAuthorities()).extracting(GrantedAuthority::getAuthority)
            .containsExactlyInAnyOrder(ROLE_EXISTING, "TEST");
  }

  @Test
  void doFilterWhenDefaultThenMfaDisabled() throws Exception {
    String ROLE_EXISTING = "ROLE_EXISTING";
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password",
            ROLE_EXISTING);
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    MockRequest request = new MockRequest();
    request.addHeader(HttpHeaders.AUTHORIZATION, "Basic " + CodecTestUtils.encodeBase64("a:b"));
    MockResponse response = new MockResponse();
    AuthenticationManager manager = mock(AuthenticationManager.class);
    TestingAuthenticationToken newAuthn = new TestingAuthenticationToken("username", "password", "TEST");
    given(manager.authenticate(any())).willReturn(newAuthn);
    BasicAuthenticationFilter filter = new BasicAuthenticationFilter(manager);
    filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain());
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    assertThat(authentication).isEqualTo(newAuthn);
  }

  // gh-18112
  @Test
  void doFilterWhenDifferentPrincipalThenDoesNotCombine() throws Exception {
    String ROLE_EXISTING = "ROLE_EXISTING";
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password",
            ROLE_EXISTING);
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    MockRequest request = new MockRequest();
    request.addHeader(HttpHeaders.AUTHORIZATION, "Basic " + CodecTestUtils.encodeBase64("a:b"));
    MockResponse response = new MockResponse();
    AuthenticationManager manager = mock(AuthenticationManager.class);
    TestingAuthenticationToken newAuthn = new TestingAuthenticationToken(existingAuthn.getName() + "different",
            "password", "TEST");
    given(manager.authenticate(any())).willReturn(newAuthn);
    BasicAuthenticationFilter filter = new BasicAuthenticationFilter(manager);
    filter.setMfaEnabled(true);
    filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain());
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    assertThat(authentication).isEqualTo(newAuthn);
  }

  /**
   * This is critical to avoid adding duplicate GrantedAuthority instances with the
   * same' authority when the issuedAt is too old and a new instance is requested.
   */
  @Test
  void doFilterWhenDefaultEqualsGrantedAuthorityThenNoDuplicates() throws Exception {
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password",
            new DefaultEqualsGrantedAuthority());
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    MockRequest request = new MockRequest();
    request.addHeader(HttpHeaders.AUTHORIZATION, "Basic " + CodecTestUtils.encodeBase64("a:b"));
    MockResponse response = new MockResponse();
    AuthenticationManager manager = mock(AuthenticationManager.class);
    given(manager.authenticate(any()))
            .willReturn(new TestingAuthenticationToken("username", "password", new DefaultEqualsGrantedAuthority()));
    BasicAuthenticationFilter filter = new BasicAuthenticationFilter(manager);
    filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain());
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    assertThat(new ArrayList<GrantedAuthority>(authentication.getAuthorities()))
            .extracting(GrantedAuthority::getAuthority)
            .containsExactly(DefaultEqualsGrantedAuthority.AUTHORITY);
  }

  @Test
  void doFilterWhenNotOverridingToBuilderThenDoesNotMergeAuthorities() throws Exception {
    TestingAuthenticationToken existingAuthn = new TestingAuthenticationToken("username", "password", "FACTORONE");
    SecurityContextHolder.setContext(new SecurityContextImpl(existingAuthn));
    MockRequest request = new MockRequest();
    request.addHeader(HttpHeaders.AUTHORIZATION, "Basic " + CodecTestUtils.encodeBase64("a:b"));
    MockResponse response = new MockResponse();
    AuthenticationManager manager = mock(AuthenticationManager.class);
    given(manager.authenticate(any()))
            .willReturn(new NonBuildableAuthenticationToken("username", "password", "FACTORTWO"));
    BasicAuthenticationFilter filter = new BasicAuthenticationFilter(manager);
    filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain());
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    SecurityAssertions.assertThat(authentication)
            .authorities()
            .extracting(GrantedAuthority::getAuthority)
            .containsExactly("FACTORTWO");
  }

  @Test
  public void doFilterWhenCustomAuthenticationConverterRequestThenAuthenticate() throws Exception {
    this.filter.setAuthenticationConverter(new TestAuthenticationConverter());
    String token = "rod:koala";
    MockRequest request = get("/ok").build();
    request.addHeader("Authorization", "Basic " + CodecTestUtils.encodeBase64(token));
    FilterChain filterChain = mock(FilterChain.class);
    MockResponse response = new MockResponse();
    this.filter.doFilter(new MockServerHttpExchange(request, response), filterChain);
    assertThat(response.getStatus()).isEqualTo(200);
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isNotNull();
    assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("rod");
  }

  @Test
  public void setAuthenticationConverterWhenNullThenException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setAuthenticationConverter(null));
  }

  static class TestAuthenticationConverter implements AuthenticationConverter {

    private final RequestMatcher matcher = pathPattern("/ignored");

    private final BasicAuthenticationConverter delegate = new BasicAuthenticationConverter();

    @Override
    public Authentication convert(ServerHttpExchange request) {
      if (this.matcher.matches(request)) {
        return null;
      }
      return this.delegate.convert(request);
    }

  }

}
