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

package infra.security.web.savedrequest;

import org.jspecify.annotations.Nullable;

import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;

import infra.http.ResponseCookie;
import infra.http.uri.UriComponents;
import infra.http.uri.UriComponentsBuilder;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.web.util.UrlUtils;
import infra.security.web.util.matcher.AnyRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.util.Assert;
import infra.web.ServerHttpExchange;

/**
 * An Implementation of {@code RequestCache} which saves the original request URI in a
 * cookie.
 *
 * @author Zeeshan Adnan
 */
public class CookieRequestCache implements RequestCache {

  private RequestMatcher requestMatcher = AnyRequestMatcher.INSTANCE;

  protected final Logger logger = LoggerFactory.getLogger(getClass());

  private static final String COOKIE_NAME = "REDIRECT_URI";

  private static final int COOKIE_MAX_AGE = -1;

  private Consumer<ResponseCookie.Builder> cookieCustomizer = (cookie) -> {
  };

  @Override
  public void saveRequest(ServerHttpExchange context) {
    if (!requestMatcher.matches(context)) {
      logger.debug("Request not saved as configured RequestMatcher did not match");
      return;
    }
    String redirectUrl = UrlUtils.buildFullRequestUrl(context);
    var savedCookie = ResponseCookie.builder(COOKIE_NAME, encodeCookie(redirectUrl));
    savedCookie.maxAge(COOKIE_MAX_AGE);
    savedCookie.secure(context.isSecure());
    savedCookie.path(getCookiePath(context));
    savedCookie.httpOnly(true);
    cookieCustomizer.accept(savedCookie);
    context.addCookie(savedCookie);
  }

  @Override
  public @Nullable SavedRequest getRequest(ServerHttpExchange request) {
    var savedRequestCookie = request.getCookie(COOKIE_NAME);
    if (savedRequestCookie == null) {
      return null;
    }
    String originalURI = decodeCookie(savedRequestCookie.getValue());
    if (originalURI == null) {
      return null;
    }
    UriComponents uriComponents = UriComponentsBuilder.forURIString(originalURI).build();
    DefaultSavedRequest.Builder builder = new DefaultSavedRequest.Builder();
    Locale locale = request.getPreferredLocale();
    if (locale != null) {
      builder.setLocales(List.of(locale));
    }
    int port = getPort(uriComponents);
    return builder.setScheme(uriComponents.getScheme())
            .setServerName(uriComponents.getHost())
            .setRequestURI(uriComponents.getPath())
            .setQueryString(uriComponents.getQuery())
            .setServerPort(port)
            .setMethod(request.getMethod())
            .setParameters(request.getParameters())
            .build();
  }

  private int getPort(UriComponents uriComponents) {
    int port = uriComponents.getPort();
    if (port != -1) {
      return port;
    }
    if ("https".equalsIgnoreCase(uriComponents.getScheme())) {
      return 443;
    }
    return 80;
  }

  @Override
  public @Nullable ServerHttpExchange getMatchingRequest(ServerHttpExchange request) {
    SavedRequest saved = getRequest(request);
    if (!matchesSavedRequest(request, saved)) {
      logger.debug("saved request doesn't match");
      return null;
    }
    removeRequest(request);
    // we know that saved is non-null because matchesSavedRequest = true
    return new SavedRequestAwareWrapper(saved, request);
  }

  @Override
  public void removeRequest(ServerHttpExchange request) {
    request.addCookie(ResponseCookie.builder(COOKIE_NAME, null)
            .secure(request.isSecure())
            .httpOnly(true)
            .path(getCookiePath(request))
            .maxAge(0));
  }

  private static String encodeCookie(String cookieValue) {
    return Base64.getEncoder().encodeToString(cookieValue.getBytes());
  }

  private @Nullable String decodeCookie(String encodedCookieValue) {
    try {
      return new String(Base64.getDecoder().decode(encodedCookieValue.getBytes()));
    }
    catch (IllegalArgumentException ex) {
      logger.debug("Failed decode cookie value " + encodedCookieValue);
      return null;
    }
  }

  private static String getCookiePath(ServerHttpExchange request) {
    return "/";
  }

  private boolean matchesSavedRequest(ServerHttpExchange request, @Nullable SavedRequest savedRequest) {
    if (savedRequest == null) {
      return false;
    }
    String currentUrl = UrlUtils.buildFullRequestUrl(request);
    return savedRequest.getRedirectUrl().equals(currentUrl);
  }

  /**
   * Allows selective use of saved requests for a subset of requests. By default any
   * request will be cached by the {@code saveRequest} method.
   * <p>
   * If set, only matching requests will be cached.
   *
   * @param requestMatcher a request matching strategy which defines which requests
   * should be cached.
   */
  public void setRequestMatcher(RequestMatcher requestMatcher) {
    Assert.notNull(requestMatcher, "requestMatcher is required");
    this.requestMatcher = requestMatcher;
  }

  /**
   * Sets the {@link Consumer}, allowing customization of cookie.
   *
   * @param cookieCustomizer customize for cookie
   */
  public void setCookieCustomizer(Consumer<ResponseCookie.Builder> cookieCustomizer) {
    Assert.notNull(cookieCustomizer, "cookieCustomizer is required");
    this.cookieCustomizer = cookieCustomizer;
  }

}
