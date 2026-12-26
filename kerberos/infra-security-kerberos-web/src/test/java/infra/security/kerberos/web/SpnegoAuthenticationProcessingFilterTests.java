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

package infra.security.kerberos.web;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.security.authentication.AnonymousAuthenticationToken;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.BadCredentialsException;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContextHolder;
import infra.security.kerberos.authentication.KerberosServiceRequestToken;
import infra.security.kerberos.authentication.KerberosTicketValidation;
import infra.security.kerberos.web.authentication.SpnegoAuthenticationProcessingFilter;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.authentication.AuthenticationSuccessHandler;
import infra.security.web.authentication.WebAuthenticationDetailsSource;
import infra.security.web.context.SecurityContextRepository;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * Test class for {@link SpnegoAuthenticationProcessingFilter}
 *
 * @author Mike Wiesner
 * @author Jeremy Stone
 */
public class SpnegoAuthenticationProcessingFilterTests {

  private SpnegoAuthenticationProcessingFilter filter;

  private AuthenticationManager authenticationManager;

  private MockRequest request;

  private MockResponse response;

  private MockServerHttpExchange context;

  private FilterChain chain;

  private AuthenticationSuccessHandler successHandler;

  private AuthenticationFailureHandler failureHandler;

  private WebAuthenticationDetailsSource detailsSource;

  // data
  private static final byte[] TEST_TOKEN = "TestToken".getBytes();

  private static final String TEST_TOKEN_BASE64 = "VGVzdFRva2Vu";

  private static KerberosTicketValidation UNUSED_TICKET_VALIDATION = mock(KerberosTicketValidation.class);

  private static final Authentication AUTHENTICATION = new KerberosServiceRequestToken("test",
          UNUSED_TICKET_VALIDATION, AuthorityUtils.createAuthorityList("ROLE_ADMIN"), TEST_TOKEN);

  private static final String HEADER = "Authorization";

  private static final String TOKEN_PREFIX_NEG = "Negotiate ";

  private static final String TOKEN_PREFIX_KERB = "Kerberos ";

  private static final String TOKEN_NTLM = "Negotiate TlRMTVNTUAABAAAAl4II4gAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==";

  private static final BadCredentialsException BCE = new BadCredentialsException("");

  @BeforeEach
  public void before() throws Exception {
    // mocking
    this.authenticationManager = mock(AuthenticationManager.class);
    this.detailsSource = new WebAuthenticationDetailsSource();
    this.filter = new SpnegoAuthenticationProcessingFilter();
    this.filter.setAuthenticationManager(this.authenticationManager);
    this.request = new MockRequest();
    this.response = new MockResponse();
    this.context = new MockServerHttpExchange(request, response);
    this.chain = mock(FilterChain.class);
    this.filter.afterPropertiesSet();
  }

  @Test
  public void testEverythingWorks() throws Exception {
    everythingWorks(TOKEN_PREFIX_NEG);
  }

  @Test
  public void testEverythingWorks_Kerberos() throws Exception {
    everythingWorks(TOKEN_PREFIX_KERB);
  }

  @Test
  public void testEverythingWorksWithHandlers() throws Exception {
    everythingWorksWithHandlers(TOKEN_PREFIX_NEG);
  }

  @Test
  public void testEverythingWorksWithHandlers_Kerberos() throws Exception {
    everythingWorksWithHandlers(TOKEN_PREFIX_KERB);
  }

  private void everythingWorksWithHandlers(String tokenPrefix) throws Exception {
    createHandler();
    everythingWorks(tokenPrefix);
    everythingWorksVerifyHandlers();
  }

  private void everythingWorksVerifyHandlers() throws Exception {
    verify(this.successHandler).onAuthenticationSuccess(context, AUTHENTICATION);
    verify(this.failureHandler, never()).onAuthenticationFailure(any(ServerHttpExchange.class), any(AuthenticationException.class));
  }

  private void everythingWorks(String tokenPrefix) throws Exception {
    // stubbing
    SecurityContextRepository securityContextRepository = mock(SecurityContextRepository.class);
    this.filter.setSecurityContextRepository(securityContextRepository);
    everythingWorksStub(tokenPrefix);

    // testing
    this.filter.doFilter(context, this.chain);
    verify(this.chain).doFilter(context);
    verify(securityContextRepository).saveContext(SecurityContextHolder.getContext(), context);
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isEqualTo(AUTHENTICATION);
  }

  @Test
  public void testNoHeader() throws Exception {
    this.filter.doFilter(context, this.chain);
    // If the header is not present, the filter is not allowed to call
    // authenticate()
    verify(this.authenticationManager, never()).authenticate(any(Authentication.class));
    // chain should go on
    verify(this.chain).doFilter(context);
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isEqualTo(null);
  }

  @Test
  public void testNTLMSSPHeader() throws Exception {
    request.addHeader(HEADER, TOKEN_NTLM);

    this.filter.doFilter(context, this.chain);
    // If the header is not present, the filter is not allowed to call
    // authenticate()
    verify(this.authenticationManager, never()).authenticate(any(Authentication.class));
    // chain should go on
    verify(this.chain).doFilter(context);
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isEqualTo(null);
  }

  @Test
  public void testAuthenticationFails() throws Exception {
    authenticationFails();
    assertThat(response.getStatus()).isEqualTo(500);
  }

  @Test
  public void testAuthenticationFailsWithHandlers() throws Exception {
    createHandler();
    authenticationFails();
    verify(this.failureHandler).onAuthenticationFailure(context, BCE);
    verify(this.successHandler, never()).onAuthenticationSuccess(any(ServerHttpExchange.class), any(Authentication.class));
  }

  @Test
  public void testAlreadyAuthenticated() throws Exception {
    try {
      Authentication existingAuth = new UsernamePasswordAuthenticationToken("mike", "mike",
              AuthorityUtils.createAuthorityList("ROLE_TEST"));
      SecurityContextHolder.getContext().setAuthentication(existingAuth);
      request.addHeader(HEADER, TOKEN_PREFIX_NEG + TEST_TOKEN_BASE64);
      this.filter.doFilter(context, this.chain);
      verify(this.authenticationManager, never()).authenticate(any(Authentication.class));
    }
    finally {
      SecurityContextHolder.clearContext();
    }
  }

  @Test
  public void testAlreadyAuthenticatedWithNotAuthenticatedToken() throws Exception {
    try {
      // this token is not authenticated yet!
      Authentication existingAuth = new UsernamePasswordAuthenticationToken("mike", "mike");
      SecurityContextHolder.getContext().setAuthentication(existingAuth);
      everythingWorks(TOKEN_PREFIX_NEG);
    }
    finally {
      SecurityContextHolder.clearContext();
    }
  }

  @Test
  public void testAlreadyAuthenticatedWithAnonymousToken() throws Exception {
    try {
      Authentication existingAuth = new AnonymousAuthenticationToken("test", "mike",
              AuthorityUtils.createAuthorityList("ROLE_TEST"));
      SecurityContextHolder.getContext().setAuthentication(existingAuth);
      everythingWorks(TOKEN_PREFIX_NEG);
    }
    finally {
      SecurityContextHolder.clearContext();
    }
  }

  @Test
  public void testAlreadyAuthenticatedNotActive() throws Exception {
    try {
      Authentication existingAuth = new UsernamePasswordAuthenticationToken("mike", "mike",
              AuthorityUtils.createAuthorityList("ROLE_TEST"));
      SecurityContextHolder.getContext().setAuthentication(existingAuth);
      this.filter.setSkipIfAlreadyAuthenticated(false);
      everythingWorks(TOKEN_PREFIX_NEG);
    }
    finally {
      SecurityContextHolder.clearContext();
    }
  }

  @Test
  public void testEverythingWorksWithHandlers_stopFilterChain() throws Exception {
    this.filter.setStopFilterChainOnSuccessfulAuthentication(true);

    createHandler();
    everythingWorksStub(TOKEN_PREFIX_NEG);

    // testing
    this.filter.doFilter(context, this.chain);
    verify(this.chain, never()).doFilter(context);
    assertThat(SecurityContextHolder.getContext().getAuthentication()).isEqualTo(AUTHENTICATION);
    everythingWorksVerifyHandlers();
  }

  private void everythingWorksStub(String tokenPrefix) throws Exception {
    request.addHeader(HEADER, tokenPrefix + TEST_TOKEN_BASE64);
    KerberosServiceRequestToken requestToken = new KerberosServiceRequestToken(TEST_TOKEN);
    requestToken.setDetails(this.detailsSource.buildDetails(new MockServerHttpExchange(request)));
    given(this.authenticationManager.authenticate(requestToken)).willReturn(AUTHENTICATION);
  }

  private void authenticationFails() throws Exception {
    // stubbing
    request.addHeader(HEADER, TOKEN_PREFIX_NEG + TEST_TOKEN_BASE64);
    given(this.authenticationManager.authenticate(any(Authentication.class))).willThrow(BCE);

    // testing
    this.filter.doFilter(context, this.chain);
    context.flush();
    // chain should stop here and it should send back a 500
    // future version should call some error handler
    verify(this.chain, never()).doFilter(any(ServerHttpExchange.class));
  }

  private void createHandler() {
    this.successHandler = mock(AuthenticationSuccessHandler.class);
    this.failureHandler = mock(AuthenticationFailureHandler.class);
    this.filter.setSuccessHandler(this.successHandler);
    this.filter.setFailureHandler(this.failureHandler);
  }

  @AfterEach
  public void after() {
    SecurityContextHolder.clearContext();
  }

}
