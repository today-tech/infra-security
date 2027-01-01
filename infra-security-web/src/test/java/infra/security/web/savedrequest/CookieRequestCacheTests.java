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

package infra.security.web.savedrequest;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import java.util.function.Consumer;

import infra.http.ResponseCookie;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.api.Cookie;

import static infra.security.web.TestMockHttpRequests.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * @author Zeeshan Adnan
 */
public class CookieRequestCacheTests {

  private static final String DEFAULT_COOKIE_NAME = "REDIRECT_URI";

  @Test
  void saveAndRemoveUseApplicationPathAndKeepFullRedirectUrl() {
    CookieRequestCache cache = new CookieRequestCache();
    MockServerHttpExchange exchange = get("/app/orders?id=1").buildContext("/app");
    cache.saveRequest(exchange);
    Cookie cookie = exchange.getResponse().getCookie(DEFAULT_COOKIE_NAME);
    assertThat(cookie.getPath()).isEqualTo("/app");
    assertThat(decodeCookie(cookie.getValue())).isEqualTo("http://localhost/app/orders?id=1");
    MockServerHttpExchange next = get("/app/login").buildContext("/app");
    cache.removeRequest(next);
    assertThat(next.getResponse().getCookie(DEFAULT_COOKIE_NAME).getPath()).isEqualTo("/app");
  }

  @Test
  public void saveRequestWhenMatchesThenSavedRequestInACookieOnResponse() {
    CookieRequestCache cookieRequestCache = new CookieRequestCache();
    MockRequest request = new MockRequest();
    request.setServerPort(443);
    request.setSecure(true);
    request.setScheme("https");
    request.setServerName("abc.com");
    request.setRequestURI("/destination");
    request.setQueryString("param1=a&param2=b&param3=1122");
    MockResponse response = new MockResponse();
    cookieRequestCache.saveRequest(new MockServerHttpExchange(request, response));
    Cookie savedCookie = response.getCookie(DEFAULT_COOKIE_NAME);
    assertThat(savedCookie).isNotNull();
    String redirectUrl = decodeCookie(savedCookie.getValue());
    assertThat(redirectUrl).isEqualTo("https://abc.com/destination?param1=a&param2=b&param3=1122");
    assertThat(savedCookie.getMaxAge()).isEqualTo(-1);
    assertThat(savedCookie.getPath()).isEqualTo("/");
    assertThat(savedCookie.isHttpOnly()).isTrue();
    assertThat(savedCookie.getSecure()).isTrue();
  }

  @Test
  public void setRequestMatcherWhenRequestMatcherIsSetNullThenThrowsIllegalArgumentException() {
    CookieRequestCache cookieRequestCache = new CookieRequestCache();
    assertThatIllegalArgumentException().isThrownBy(() -> cookieRequestCache.setRequestMatcher(null));
  }

  @Test
  public void getMatchingRequestWhenRequestMatcherDefinedThenReturnsCorrectSubsetOfCachedRequests() {
    CookieRequestCache cookieRequestCache = new CookieRequestCache();
    cookieRequestCache.setRequestMatcher((request) -> request.getRequestURI().equals("/expected-destination"));
    MockRequest request = new MockRequest("GET", "/destination");
    MockResponse response = new MockResponse();
    cookieRequestCache.saveRequest(new MockServerHttpExchange(request, response));
    SavedRequest savedRequest = cookieRequestCache.getRequest(new MockServerHttpExchange(request, response));
    assertThat(savedRequest).isNull();
    ServerHttpExchange matchingRequest = cookieRequestCache.getMatchingRequest(new MockServerHttpExchange(request, response));
    assertThat(matchingRequest).isNull();
  }

  @Test
  public void getRequestWhenRequestIsWithoutCookiesThenReturnsNullSavedRequest() {
    CookieRequestCache cookieRequestCache = new CookieRequestCache();
    SavedRequest savedRequest = cookieRequestCache.getRequest(new MockServerHttpExchange());
    assertThat(savedRequest).isNull();
  }

  @Test
  public void getRequestWhenRequestDoesNotContainSavedRequestCookieThenReturnsNull() {
    CookieRequestCache cookieRequestCache = new CookieRequestCache();
    MockRequest request = new MockRequest();
    request.setCookies(new Cookie("abc_cookie", "value"));
    SavedRequest savedRequest = cookieRequestCache.getRequest(new MockServerHttpExchange(request));
    assertThat(savedRequest).isNull();
  }

  @Test
  public void getRequestWhenRequestContainsSavedRequestCookieThenReturnsSaveRequest() {
    CookieRequestCache cookieRequestCache = new CookieRequestCache();
    MockRequest request = new MockRequest();
    String redirectUrl = "https://abc.com/destination?param1=a&param2=b&param3=1122";
    request.setCookies(new Cookie(DEFAULT_COOKIE_NAME, encodeCookie(redirectUrl)));
    SavedRequest savedRequest = cookieRequestCache.getRequest(new MockServerHttpExchange(request));
    assertThat(savedRequest).isNotNull();
    assertThat(savedRequest.getRedirectUrl()).isEqualTo(redirectUrl);
    assertThat(savedRequest.getLocales()).isEmpty();
  }

  @Test
  public void getRequestWhenRequestContainsSavedRequestCookieThenSavedRequestContainsRequestParameters() {
    CookieRequestCache cookieRequestCache = new CookieRequestCache();
    MockRequest request = new MockRequest();
    request.setCookies(new Cookie(DEFAULT_COOKIE_NAME, encodeCookie("https://abc.com/destination")));
    request.setParameter("single", "first");
    request.addParameter("multi", "second");
    request.addParameter("multi", "third");
    SavedRequest savedRequest = cookieRequestCache.getRequest(new MockServerHttpExchange(request));
    assertThat(savedRequest).isNotNull();
    assertThat(savedRequest.getParameterValues("single")).containsExactly("first");
    assertThat(savedRequest.getParameterValues("multi")).containsExactly("second", "third");
    assertThat(savedRequest.getParameterMap()).containsKeys("single", "multi");
  }

  @Test
  public void matchingRequestWhenRequestDoesNotContainSavedRequestCookieThenReturnsNull() {
    CookieRequestCache cookieRequestCache = new CookieRequestCache();
    MockResponse response = new MockResponse();
    ServerHttpExchange matchingRequest = cookieRequestCache.getMatchingRequest(new MockServerHttpExchange(new MockRequest(), response));
    assertThat(matchingRequest).isNull();
    assertThat(response.getCookie(DEFAULT_COOKIE_NAME)).isNull();
  }

  @Test
  public void matchingRequestWhenRequestContainsSavedRequestCookieThenSetsAnExpiredCookieInResponse() {
    CookieRequestCache cookieRequestCache = new CookieRequestCache();
    MockRequest request = new MockRequest();
    request.setServerPort(443);
    request.setSecure(true);
    request.setScheme("https");
    request.setServerName("abc.com");
    request.setRequestURI("/destination");
    request.setQueryString("param1=a&param2=b&param3=1122");
    String redirectUrl = "https://abc.com/destination?param1=a&param2=b&param3=1122";
    request.setCookies(new Cookie(DEFAULT_COOKIE_NAME, encodeCookie(redirectUrl)));
    MockResponse response = new MockResponse();
    cookieRequestCache.getMatchingRequest(new MockServerHttpExchange(request, response));
    Cookie expiredCookie = response.getCookie(DEFAULT_COOKIE_NAME);
    assertThat(expiredCookie).isNotNull();
    assertThat(expiredCookie.getValue()).isEmpty();
    assertThat(expiredCookie.getMaxAge()).isZero();
  }

  @Test
  public void requestWhenDoesNotMatchSavedRequestThenDoesNotClearCookie() {
    CookieRequestCache cookieRequestCache = new CookieRequestCache();
    MockRequest request = new MockRequest();
    request.setServerPort(443);
    request.setSecure(true);
    request.setScheme("https");
    request.setServerName("abc.com");
    request.setRequestURI("/destination");
    String redirectUrl = "https://abc.com/api";
    request.setCookies(new Cookie(DEFAULT_COOKIE_NAME, encodeCookie(redirectUrl)));
    MockResponse response = new MockResponse();
    final ServerHttpExchange matchingRequest = cookieRequestCache.getMatchingRequest(new MockServerHttpExchange(request, response));
    assertThat(matchingRequest).isNull();
    Cookie expiredCookie = response.getCookie(DEFAULT_COOKIE_NAME);
    assertThat(expiredCookie).isNull();
  }

  @Test
  public void matchingRequestWhenUrlEncodedQueryParametersThenDoesNotDuplicate() {
    CookieRequestCache cookieRequestCache = new CookieRequestCache();
    MockRequest request = new MockRequest();
    request.setServerPort(443);
    request.setSecure(true);
    request.setScheme("https");
    request.setServerName("abc.com");
    request.setRequestURI("/destination");
    request.setQueryString("goto=https%3A%2F%2Fstart.spring.io");
    request.setParameter("goto", "https://start.spring.io");
    String redirectUrl = "https://abc.com/destination?goto=https%3A%2F%2Fstart.spring.io";
    request.setCookies(new Cookie(DEFAULT_COOKIE_NAME, encodeCookie(redirectUrl)));
    MockResponse response = new MockResponse();
    ServerHttpExchange matchingRequest = cookieRequestCache.getMatchingRequest(new MockServerHttpExchange(request, response));
    assertThat(matchingRequest).isNotNull();
    assertThat(matchingRequest.getParameterValues("goto")).containsExactly("https://start.spring.io", "https%3A%2F%2Fstart.spring.io");
  }

  @Test
  public void removeRequestWhenInvokedThenSetsAnExpiredCookieOnResponse() {
    CookieRequestCache cookieRequestCache = new CookieRequestCache();
    MockResponse response = new MockResponse();
    cookieRequestCache.removeRequest(new MockServerHttpExchange(new MockRequest(), response));
    Cookie expiredCookie = response.getCookie(DEFAULT_COOKIE_NAME);
    assertThat(expiredCookie).isNotNull();
    assertThat(expiredCookie.getValue()).isEmpty();
    assertThat(expiredCookie.getMaxAge()).isZero();
  }

  @Test
  public void matchingRequestWhenMatchThenKeepOriginalRequestLocale() {
    CookieRequestCache cookieRequestCache = new CookieRequestCache();
    MockRequest request = new MockRequest();
    request.setServerPort(443);
    request.setSecure(true);
    request.setScheme("https");
    request.setServerName("example.com");
    request.setRequestURI("/destination");
    request.setPreferredLocales(Arrays.asList(Locale.FRENCH, Locale.GERMANY));
    String redirectUrl = "https://example.com/destination";
    request.setCookies(new Cookie(DEFAULT_COOKIE_NAME, encodeCookie(redirectUrl)));
    MockResponse response = new MockResponse();
    ServerHttpExchange matchingRequest = cookieRequestCache.getMatchingRequest(new MockServerHttpExchange(request, response));
    assertThat(matchingRequest).isNotNull();
    assertThat(matchingRequest.getPreferredLocale()).isEqualTo(Locale.FRENCH);
  }

  @Test
  public void setCookieCustomizer() {
    Consumer<ResponseCookie.Builder> cookieCustomizer = (cookie) -> {
      cookie.sameSite("Strict");
    };
    CookieRequestCache cookieRequestCache = new CookieRequestCache();
    cookieRequestCache.setCookieCustomizer(cookieCustomizer);
    MockResponse response = new MockResponse();
    cookieRequestCache.saveRequest(new MockServerHttpExchange(new MockRequest(), response));
    Cookie savedCookie = response.getCookie(DEFAULT_COOKIE_NAME);
    assertThat(savedCookie).isNotNull();
    assertThat(savedCookie.getAttribute("SameSite")).isEqualTo("Strict");
  }

  private static String encodeCookie(String cookieValue) {
    return Base64.getEncoder().encodeToString(cookieValue.getBytes());
  }

  private static String decodeCookie(String encodedCookieValue) {
    return new String(Base64.getDecoder().decode(encodedCookieValue.getBytes()));
  }

  // gh-15905
  @Test
  public void illegalCookieValueReturnNull() {
    CookieRequestCache cookieRequestCache = new CookieRequestCache();
    MockRequest request = new MockRequest();
    request.setCookies(new Cookie(DEFAULT_COOKIE_NAME, "123^456"));
    SavedRequest savedRequest = cookieRequestCache.getRequest(new MockServerHttpExchange(request));
    assertThat(savedRequest).isNull();
  }

}
