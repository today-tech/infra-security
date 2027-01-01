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

package infra.security.web.access;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.io.IOException;
import java.util.Locale;

import infra.context.MessageSource;
import infra.core.i18n.LocaleContextHolder;
import infra.security.access.AccessDeniedException;
import infra.security.authentication.AnonymousAuthenticationToken;
import infra.security.authentication.AuthenticationTrustResolverImpl;
import infra.security.authentication.BadCredentialsException;
import infra.security.authentication.RememberMeAuthenticationToken;
import infra.security.core.AuthenticationException;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.web.AuthenticationEntryPoint;
import infra.security.web.WebAttributes;
import infra.security.web.savedrequest.HttpSessionRequestCache;
import infra.security.web.savedrequest.RequestCache;
import infra.security.web.savedrequest.SavedRequest;
import infra.session.Session;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;
import infra.web.mock.api.MockException;

import static infra.security.web.TestMockHttpRequests.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.willThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * Tests {@link ExceptionTranslationFilter}.
 *
 * @author Ben Alex
 * @author Gengwu Zhao
 */
public class ExceptionTranslationFilterTests {

  @AfterEach
  @BeforeEach
  public void clearContext() {
    SecurityContextHolder.clearContext();
  }

  private static String getSavedRequestUrl(ServerHttpExchange request) {
    Session session = request.getSession(false);
    if (session == null) {
      return null;
    }
    HttpSessionRequestCache rc = new HttpSessionRequestCache();
    SavedRequest sr = rc.getRequest(request);
    return sr.getRedirectUrl();
  }

  @Test
  public void methodAccessDeniedUsesCurrentChainAndRestoresPreviousHandler() throws Exception {
    MockServerHttpExchange exchange = new MockServerHttpExchange(get("/secure").build());
    AccessDeniedHandler previous = mock(AccessDeniedHandler.class);
    exchange.setAttribute(WebAttributes.ACCESS_DENIED_HANDLER, previous);
    SecurityContextHolder.getContext().setAuthentication(new AnonymousAuthenticationToken("key", "anonymous",
            AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")));
    ExceptionTranslationFilter filter = new ExceptionTranslationFilter(this.mockEntryPoint);
    filter.doFilter(exchange, request -> {
      AccessDeniedHandler handler = (AccessDeniedHandler) request.getAttribute(WebAttributes.ACCESS_DENIED_HANDLER);
      handler.handle(request, new AccessDeniedException("Denied"));
    });
    assertThat(exchange.getResponse().getRedirectedUrl()).isEqualTo("/login.jsp");
    assertThat(exchange.getAttribute(WebAttributes.ACCESS_DENIED_HANDLER)).isSameAs(previous);
    verifyNoMoreInteractions(previous);
  }

  @Test
  public void testAccessDeniedWhenAnonymous() throws Exception {
    // Setup our HTTP request
    MockRequest request = get("/mycontext/secure/page.html").build();
    // Setup the FilterChain to thrown an access denied exception
    FilterChain fc = mockFilterChainWithException(new AccessDeniedException(""));
    // Setup SecurityContextHolder, as filter needs to check if user is
    // anonymous
    SecurityContextHolder.getContext()
            .setAuthentication(new AnonymousAuthenticationToken("ignored", "ignored",
                    AuthorityUtils.createAuthorityList("IGNORED")));
    // Test
    ExceptionTranslationFilter filter = new ExceptionTranslationFilter(this.mockEntryPoint);
    filter.setAuthenticationTrustResolver(new AuthenticationTrustResolverImpl());
    assertThat(filter.getAuthenticationTrustResolver()).isNotNull();
    MockResponse response = new MockResponse();
    filter.doFilter(new MockServerHttpExchange(request, response), fc);
    assertThat(response.getRedirectedUrl()).isEqualTo("/login.jsp");
  }

  @Test
  public void testAccessDeniedWhenAnonymousThenIncludesAuthenticationRequest() throws Exception {
    // Setup our HTTP request
    MockRequest request = new MockRequest("GET", "/");
    FilterChain fc = mockFilterChainWithException(new AccessDeniedException(""));
    AnonymousAuthenticationToken token = new AnonymousAuthenticationToken("ignored", "ignored",
            AuthorityUtils.createAuthorityList("IGNORED"));
    SecurityContextHolder.getContext().setAuthentication(token);
    AuthenticationEntryPoint entryPoint = mock(AuthenticationEntryPoint.class);
    ExceptionTranslationFilter filter = new ExceptionTranslationFilter(entryPoint);
    MockResponse response = new MockResponse();
    filter.doFilter(new MockServerHttpExchange(request, response), fc);
    ArgumentCaptor<AuthenticationException> ex = ArgumentCaptor.forClass(AuthenticationException.class);
    verify(entryPoint).commence(any(), ex.capture());
    assertThat(ex.getValue().getAuthenticationRequest()).isEqualTo(token);
  }

  @Test
  public void testAccessDeniedWithRememberMe() throws Exception {
    // Setup our HTTP request
    MockRequest request = get("/mycontext/secure/page.html").build();
    // Setup the FilterChain to thrown an access denied exception
    FilterChain fc = mockFilterChainWithException(new AccessDeniedException(""));
    // Setup SecurityContextHolder, as filter needs to check if user is remembered
    SecurityContext securityContext = SecurityContextHolder.createEmptyContext();
    securityContext.setAuthentication(
            new RememberMeAuthenticationToken("ignored", "ignored", AuthorityUtils.createAuthorityList("IGNORED")));
    SecurityContextHolder.setContext(securityContext);
    RequestCache requestCache = new HttpSessionRequestCache();
    // Test
    ExceptionTranslationFilter filter = new ExceptionTranslationFilter(this.mockEntryPoint, requestCache);
    MockResponse response = new MockResponse();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    filter.doFilter(context, fc);
    assertThat(response.getRedirectedUrl()).isEqualTo("/login.jsp");
    assertThat(getSavedRequestUrl(context)).isEqualTo(requestCache.getRequest(new MockServerHttpExchange(request, response)).getRedirectUrl());
  }

  @Test
  public void testAccessDeniedWhenNonAnonymous() throws Exception {
    // Setup our HTTP request
    MockRequest request = get("/secure/page.html").build();
    // Setup the FilterChain to thrown an access denied exception
    FilterChain fc = mockFilterChainWithException(new AccessDeniedException(""));
    // Setup SecurityContextHolder, as filter needs to check if user is
    // anonymous
    SecurityContextHolder.clearContext();
    // Setup a new AccessDeniedHandlerImpl that will do a "forward"
    AccessDeniedHandlerImpl adh = new AccessDeniedHandlerImpl();
    adh.setErrorPage("/error.jsp");
    // Test
    ExceptionTranslationFilter filter = new ExceptionTranslationFilter(this.mockEntryPoint);
    filter.setAccessDeniedHandler(adh);
    MockResponse response = new MockResponse();
    filter.doFilter(new MockServerHttpExchange(request, response), fc);
    assertThat(response.getStatus()).isEqualTo(403);
    assertThat(request.getAttribute(WebAttributes.ACCESS_DENIED_403))
            .isExactlyInstanceOf(AccessDeniedException.class);
  }

  @Test
  public void testLocalizedErrorMessages() throws Exception {
    // Setup our HTTP request
    MockRequest request = get("/secure/page.html").build();
    // Setup the FilterChain to thrown an access denied exception
    FilterChain fc = mockFilterChainWithException(new AccessDeniedException(""));
    // Setup SecurityContextHolder, as filter needs to check if user is
    // anonymous
    SecurityContextHolder.getContext()
            .setAuthentication(new AnonymousAuthenticationToken("ignored", "ignored",
                    AuthorityUtils.createAuthorityList("IGNORED")));
    // Test
    ExceptionTranslationFilter filter = new ExceptionTranslationFilter(
            (req, ae) -> req.sendError(403, ae.getMessage()));
    filter.setAuthenticationTrustResolver(new AuthenticationTrustResolverImpl());
    assertThat(filter.getAuthenticationTrustResolver()).isNotNull();
    LocaleContextHolder.setDefaultLocale(Locale.GERMAN);
    MockResponse response = new MockResponse();
    filter.doFilter(new MockServerHttpExchange(request, response), fc);
    assertThat(response.getErrorMessage())
            .isEqualTo("Vollst\u00e4ndige Authentifikation wird ben\u00f6tigt um auf diese Resource zuzugreifen");
  }

  @Test
  public void redirectedToLoginFormAndSessionShowsOriginalTargetWhenAuthenticationException() throws Exception {
    // Setup our HTTP request
    MockRequest request = get("/mycontext/secure/page.html").build();
    // Setup the FilterChain to thrown an authentication failure exception
    FilterChain fc = mockFilterChainWithException(new BadCredentialsException(""));
    // Test
    RequestCache requestCache = new HttpSessionRequestCache();
    ExceptionTranslationFilter filter = new ExceptionTranslationFilter(this.mockEntryPoint, requestCache);
    filter.afterPropertiesSet();
    MockResponse response = new MockResponse();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    filter.doFilter(context, fc);
    assertThat(response.getRedirectedUrl()).isEqualTo("/login.jsp");
    assertThat(getSavedRequestUrl(context)).isEqualTo(requestCache.getRequest(new MockServerHttpExchange(request, response)).getRedirectUrl());
  }

  @Test
  public void redirectedToLoginFormAndSessionShowsOriginalTargetWithExoticPortWhenAuthenticationException()
          throws Exception {
    // Setup our HTTP request
    MockRequest request = get("http://localhost:8080/mycontext/secure/page.html").build();
    // Setup the FilterChain to thrown an authentication failure exception
    FilterChain fc = mockFilterChainWithException(new BadCredentialsException(""));
    // Test
    HttpSessionRequestCache requestCache = new HttpSessionRequestCache();
    ExceptionTranslationFilter filter = new ExceptionTranslationFilter(this.mockEntryPoint, requestCache);
    filter.afterPropertiesSet();
    MockResponse response = new MockResponse();
    filter.doFilter(new MockServerHttpExchange(request, response), fc);
    assertThat(response.getRedirectedUrl()).isEqualTo("/login.jsp");
  }

  @Test
  public void startupDetectsMissingAuthenticationEntryPoint() {
    assertThatIllegalArgumentException().isThrownBy(() -> new ExceptionTranslationFilter(null));
  }

  @Test
  public void startupDetectsMissingRequestCache() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new ExceptionTranslationFilter(this.mockEntryPoint, null));
  }

  @Test
  public void successfulAccessGrant() throws Exception {
    // Setup our HTTP request
    MockRequest request = get("/secure/page.html").build();
    // Test
    ExceptionTranslationFilter filter = new ExceptionTranslationFilter(this.mockEntryPoint);
    assertThat(filter.getAuthenticationEntryPoint()).isSameAs(this.mockEntryPoint);
    MockResponse response = new MockResponse();
    filter.doFilter(new MockServerHttpExchange(request, response), mock(FilterChain.class));
  }

  @Test
  public void thrownIOExceptionMockExceptionAndRuntimeExceptionsAreRethrown() throws Exception {
    ExceptionTranslationFilter filter = new ExceptionTranslationFilter(this.mockEntryPoint);
    filter.afterPropertiesSet();
    Exception[] exceptions = { new IOException(), new MockException(), new RuntimeException() };
    for (Exception exception : exceptions) {
      FilterChain fc = mockFilterChainWithException(exception);
      assertThatExceptionOfType(Exception.class)
              .isThrownBy(() -> filter.doFilter(new MockServerHttpExchange(), fc))
              .isSameAs(exception);
    }
  }

  @Test
  public void doFilterWhenResponseCommittedThenRethrowsException() {
    this.mockEntryPoint = mock(AuthenticationEntryPoint.class);
    FilterChain chain = (request) -> {
      request.sendError(400);
      throw new AccessDeniedException("Denied");
    };
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    ExceptionTranslationFilter filter = new ExceptionTranslationFilter(this.mockEntryPoint);
    assertThatExceptionOfType(IllegalStateException.class)
            .isThrownBy(() -> filter.doFilter(new MockServerHttpExchange(request, response), chain))
            .withCauseInstanceOf(AccessDeniedException.class);
    verifyNoMoreInteractions(this.mockEntryPoint);
  }

  @Test
  public void setMessageSourceWhenNullThenThrowsException() {
    ExceptionTranslationFilter filter = new ExceptionTranslationFilter(this.mockEntryPoint);
    assertThatIllegalArgumentException().isThrownBy(() -> filter.setMessageSource(null));
  }

  @Test
  public void setMessageSourceWhenNotNullThenCanGet() {
    MessageSource source = mock(MessageSource.class);
    ExceptionTranslationFilter filter = new ExceptionTranslationFilter(this.mockEntryPoint);
    filter.setMessageSource(source);
    String code = "code";
    filter.messages.getMessage(code);
    verify(source).getMessage(eq(code), any(), any());
  }

  private FilterChain mockFilterChainWithException(Exception exception) throws Exception {
    FilterChain fc = mock(FilterChain.class);
    willThrow(exception).given(fc).doFilter(any(ServerHttpExchange.class));
    return fc;
  }

  private AuthenticationEntryPoint mockEntryPoint = (request, authException) -> request
          .sendRedirect("/login.jsp");

}
