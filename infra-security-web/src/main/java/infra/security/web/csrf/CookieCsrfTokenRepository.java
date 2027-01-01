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

package infra.security.web.csrf;

import org.jspecify.annotations.Nullable;

import java.util.UUID;
import java.util.function.Consumer;

import infra.http.HttpCookie;
import infra.http.ResponseCookie;
import infra.security.web.util.UrlUtils;
import infra.util.Assert;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;

/**
 * A {@link CsrfTokenRepository} that persists the CSRF token in a cookie named
 * "XSRF-TOKEN" and reads from the header "X-XSRF-TOKEN" following the conventions of
 * AngularJS. When using with AngularJS be sure to use {@link #withHttpOnlyFalse()}.
 *
 * @author Rob Winch
 * @author Steve Riesenberg
 * @author Alex Montoya
 */
public final class CookieCsrfTokenRepository implements CsrfTokenRepository {

  static final String DEFAULT_CSRF_COOKIE_NAME = "XSRF-TOKEN";

  static final String DEFAULT_CSRF_PARAMETER_NAME = "_csrf";

  static final String DEFAULT_CSRF_HEADER_NAME = "X-XSRF-TOKEN";

  private static final String CSRF_TOKEN_REMOVED_ATTRIBUTE_NAME = CookieCsrfTokenRepository.class.getName()
          .concat(".REMOVED");

  private String parameterName = DEFAULT_CSRF_PARAMETER_NAME;

  private String headerName = DEFAULT_CSRF_HEADER_NAME;

  private String cookieName = DEFAULT_CSRF_COOKIE_NAME;

  private boolean cookieHttpOnly = true;

  private @Nullable String cookiePath;

  private @Nullable String cookieDomain;

  private @Nullable Boolean secure;

  private Consumer<ResponseCookie.Builder> cookieCustomizer = (builder) -> {
  };

  /**
   * Add a {@link Consumer} for a {@code ResponseCookieBuilder} that will be invoked for
   * each cookie being built, just before the call to {@code build()}.
   *
   * @param cookieCustomizer consumer for a cookie builder
   */
  public void setCookieCustomizer(Consumer<ResponseCookie.Builder> cookieCustomizer) {
    Assert.notNull(cookieCustomizer, "cookieCustomizer is required");
    this.cookieCustomizer = cookieCustomizer;
  }

  @Override
  public CsrfToken generateToken(ServerHttpExchange context) {
    return new DefaultCsrfToken(this.headerName, this.parameterName, createNewToken());
  }

  @Override
  public void saveToken(@Nullable CsrfToken token, ServerHttpExchange context) {
    String tokenValue = (token != null) ? token.getToken() : "";

    ResponseCookie.Builder cookieBuilder = ResponseCookie.builder(this.cookieName, tokenValue)
            .secure((this.secure != null) ? this.secure : context.isSecure())
            .path(StringUtils.isNotEmpty(this.cookiePath) ? this.cookiePath : UrlUtils.getCookiePath(context))
            .maxAge((token != null) ? -1 : 0)
            .httpOnly(this.cookieHttpOnly)
            .domain(this.cookieDomain);

    this.cookieCustomizer.accept(cookieBuilder);

    ResponseCookie responseCookie = cookieBuilder.build();
    context.addCookie(responseCookie);

    // Set request attribute to signal that response has blank cookie value,
    // which allows loadToken to return null when token has been removed
    if (StringUtils.isEmpty(tokenValue)) {
      context.setAttribute(CSRF_TOKEN_REMOVED_ATTRIBUTE_NAME, Boolean.TRUE);
    }
    else {
      context.removeAttribute(CSRF_TOKEN_REMOVED_ATTRIBUTE_NAME);
    }
  }

  @Override
  public @Nullable CsrfToken loadToken(ServerHttpExchange context) {
    // Return null when token has been removed during the current request
    // which allows loadDeferredToken to re-generate the token
    if (Boolean.TRUE.equals(context.getAttribute(CSRF_TOKEN_REMOVED_ATTRIBUTE_NAME))) {
      return null;
    }
    HttpCookie cookie = context.getCookie(cookieName);
    if (cookie == null) {
      return null;
    }
    String token = cookie.getValue();
    if (StringUtils.isEmpty(token)) {
      return null;
    }
    return new DefaultCsrfToken(this.headerName, this.parameterName, token);
  }

  /**
   * Sets the name of the HTTP request parameter that should be used to provide a token.
   *
   * @param parameterName the name of the HTTP request parameter that should be used to
   * provide a token
   */
  public void setParameterName(String parameterName) {
    Assert.notNull(parameterName, "parameterName is required");
    this.parameterName = parameterName;
  }

  /**
   * Sets the name of the HTTP header that should be used to provide the token.
   *
   * @param headerName the name of the HTTP header that should be used to provide the
   * token
   */
  public void setHeaderName(String headerName) {
    Assert.notNull(headerName, "headerName is required");
    this.headerName = headerName;
  }

  /**
   * Sets the name of the cookie that the expected CSRF token is saved to and read from.
   *
   * @param cookieName the name of the cookie that the expected CSRF token is saved to
   * and read from
   */
  public void setCookieName(String cookieName) {
    Assert.notNull(cookieName, "cookieName is required");
    this.cookieName = cookieName;
  }

  /**
   * Factory method to conveniently create an instance that creates cookies where
   * {@link ResponseCookie#isHttpOnly()} is set to false.
   *
   * @return an instance of CookieCsrfTokenRepository that creates cookies where
   * {@link ResponseCookie#isHttpOnly()} is set to false.
   */
  public static CookieCsrfTokenRepository withHttpOnlyFalse() {
    CookieCsrfTokenRepository result = new CookieCsrfTokenRepository();
    result.cookieHttpOnly = false;
    return result;
  }

  private String createNewToken() {
    return UUID.randomUUID().toString();
  }

  /**
   * Set the path that the Cookie will be created with. This will override the default
   * functionality which uses the request context as the path.
   *
   * @param path the path to use
   */
  public void setCookiePath(String path) {
    this.cookiePath = path;
  }

  /**
   * Get the path that the CSRF cookie will be set to.
   *
   * @return the path to be used.
   */
  public @Nullable String getCookiePath() {
    return this.cookiePath;
  }

  public void setCookieDomain(@Nullable String cookieDomain) {
    this.cookieDomain = cookieDomain;
  }

  public void setSecure(@Nullable Boolean secure) {
    this.secure = secure;
  }

}
