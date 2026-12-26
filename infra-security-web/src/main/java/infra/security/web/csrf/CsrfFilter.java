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

package infra.security.web.csrf;

import org.jspecify.annotations.Nullable;

import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashSet;

import infra.core.AttributeAccessor;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.access.AccessDeniedException;
import infra.security.crypto.codec.Utf8;
import infra.security.web.access.AccessDeniedHandler;
import infra.security.web.access.AccessDeniedHandlerImpl;
import infra.security.web.util.UrlUtils;
import infra.security.web.util.matcher.RequestMatcher;
import infra.session.Session;
import infra.util.Assert;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;

/**
 * <p>
 * Applies
 * <a href="https://www.owasp.org/index.php/Cross-Site_Request_Forgery_(CSRF)" >CSRF</a>
 * protection using a synchronizer token pattern. Developers are required to ensure that
 * {@link CsrfFilter} is invoked for any request that allows state to change. Typically
 * this just means that they should ensure their web application follows proper REST
 * semantics (i.e. do not change state with the HTTP methods GET, HEAD, TRACE, OPTIONS).
 * </p>
 *
 * <p>
 * Typically the {@link CsrfTokenRepository} implementation chooses to store the
 * {@link CsrfToken} in {@link Session} with {@link HttpSessionCsrfTokenRepository}.
 * This is preferred to storing the token in a cookie which can be modified by a client
 * application.
 * </p>
 *
 * @author Rob Winch
 * @author Steve Riesenberg
 */
public final class CsrfFilter implements Filter {

  /**
   * The default {@link RequestMatcher} that indicates if CSRF protection is required or
   * not. The default is to ignore GET, HEAD, TRACE, OPTIONS and process all other
   * requests.
   */
  public static final RequestMatcher DEFAULT_CSRF_MATCHER = new DefaultRequiresCsrfMatcher();

  /**
   * The attribute name to use when marking a given request as one that should not be
   * filtered.
   * <p>
   * To use, set the attribute on your {@link ServerHttpExchange}: <pre>
   * 	CsrfFilter.skipRequest(request);
   * </pre>
   */
  private static final String SHOULD_NOT_FILTER = "SHOULD_NOT_FILTER" + CsrfFilter.class.getName();

  private final Logger logger = LoggerFactory.getLogger(getClass());

  private final CsrfTokenRepository tokenRepository;

  private RequestMatcher requireCsrfProtectionMatcher = DEFAULT_CSRF_MATCHER;

  private AccessDeniedHandler accessDeniedHandler = new AccessDeniedHandlerImpl();

  private CsrfTokenRequestHandler requestHandler = new XorCsrfTokenRequestAttributeHandler();

  /**
   * Creates a new instance.
   *
   * @param tokenRepository the {@link CsrfTokenRepository} to use
   */
  public CsrfFilter(CsrfTokenRepository tokenRepository) {
    Assert.notNull(tokenRepository, "tokenRepository is required");
    this.tokenRepository = tokenRepository;
  }

  private boolean shouldNotFilter(ServerHttpExchange request) {
    return Boolean.TRUE.equals(request.getAttribute(SHOULD_NOT_FILTER));
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    if (shouldNotFilter(request)) {
      chain.doFilter(request);
      return;
    }
    DeferredCsrfToken deferredCsrfToken = this.tokenRepository.loadDeferredToken(request);
    request.setAttribute(DeferredCsrfToken.class.getName(), deferredCsrfToken);
    this.requestHandler.handle(request, deferredCsrfToken);
    if (!this.requireCsrfProtectionMatcher.matches(request)) {
      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Did not protect against CSRF since request did not match "
                + this.requireCsrfProtectionMatcher);
      }
      chain.doFilter(request);
      return;
    }
    CsrfToken csrfToken = deferredCsrfToken.get();
    String actualToken = this.requestHandler.resolveCsrfTokenValue(request, csrfToken);
    if (actualToken != null && this.logger.isTraceEnabled()) {
      this.logger.trace("Found a CSRF token in the request");
    }
    if (!equalsConstantTime(csrfToken.getToken(), actualToken)) {
      boolean missingToken = deferredCsrfToken.isGenerated();
      if (logger.isDebugEnabled()) {
        logger.debug("Invalid CSRF token found for {}", UrlUtils.buildFullRequestUrl(request));
      }
      AccessDeniedException exception = (!missingToken) ? new InvalidCsrfTokenException(csrfToken, actualToken)
              : new MissingCsrfTokenException(actualToken);
      this.accessDeniedHandler.handle(request, exception);
      return;
    }
    chain.doFilter(request);
  }

  public static void skipRequest(AttributeAccessor request) {
    request.setAttribute(SHOULD_NOT_FILTER, Boolean.TRUE);
  }

  /**
   * Specifies a {@link RequestMatcher} that is used to determine if CSRF protection
   * should be applied. If the {@link RequestMatcher} returns true for a given request,
   * then CSRF protection is applied.
   *
   * <p>
   * The default is to apply CSRF protection for any HTTP method other than GET, HEAD,
   * TRACE, OPTIONS.
   * </p>
   *
   * @param requireCsrfProtectionMatcher the {@link RequestMatcher} used to determine if
   * CSRF protection should be applied.
   */
  public void setRequireCsrfProtectionMatcher(RequestMatcher requireCsrfProtectionMatcher) {
    Assert.notNull(requireCsrfProtectionMatcher, "requireCsrfProtectionMatcher is required");
    this.requireCsrfProtectionMatcher = requireCsrfProtectionMatcher;
  }

  /**
   * Specifies a {@link AccessDeniedHandler} that should be used when CSRF protection
   * fails.
   *
   * <p>
   * The default is to use AccessDeniedHandlerImpl with no arguments.
   * </p>
   *
   * @param accessDeniedHandler the {@link AccessDeniedHandler} to use
   */
  public void setAccessDeniedHandler(AccessDeniedHandler accessDeniedHandler) {
    Assert.notNull(accessDeniedHandler, "accessDeniedHandler is required");
    this.accessDeniedHandler = accessDeniedHandler;
  }

  /**
   * Specifies a {@link CsrfTokenRequestHandler} that is used to make the
   * {@link CsrfToken} available as a request attribute.
   *
   * <p>
   * The default is {@link XorCsrfTokenRequestAttributeHandler}.
   * </p>
   *
   * @param requestHandler the {@link CsrfTokenRequestHandler} to use
   */
  public void setRequestHandler(CsrfTokenRequestHandler requestHandler) {
    Assert.notNull(requestHandler, "requestHandler is required");
    this.requestHandler = requestHandler;
  }

  /**
   * Constant time comparison to prevent against timing attacks.
   */
  private static boolean equalsConstantTime(String expected, @Nullable String actual) {
    if (expected == actual) {
      return true;
    }
    if (expected == null || actual == null) {
      return false;
    }
    // Encode after ensure that the string is not null
    byte[] expectedBytes = Utf8.encode(expected);
    byte[] actualBytes = Utf8.encode(actual);
    return MessageDigest.isEqual(expectedBytes, actualBytes);
  }

  private static final class DefaultRequiresCsrfMatcher implements RequestMatcher {

    private final HashSet<String> allowedMethods = new HashSet<>(Arrays.asList("GET", "HEAD", "TRACE", "OPTIONS"));

    @Override
    public boolean matches(ServerHttpExchange request) {
      return !this.allowedMethods.contains(request.getMethodAsString());
    }

    @Override
    public String toString() {
      return "IsNotHttpMethod " + this.allowedMethods;
    }

  }

}
