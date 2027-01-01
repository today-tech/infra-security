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

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.http.HttpHeaders;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.api.Cookie;

import static infra.security.web.TestMockHttpRequests.get;
import static infra.security.web.csrf.CsrfTokenAssert.assertThatCsrfToken;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

/**
 * @author Rob Winch
 * @author Alex Montoya
 */
class CookieCsrfTokenRepositoryTests {

  CookieCsrfTokenRepository repository;

  MockResponse response;

  MockRequest request;

  @BeforeEach
  void setup() {
    this.repository = new CookieCsrfTokenRepository();
    this.request = new MockRequest();
    this.response = new MockResponse();
  }

  @Test
  void generateToken() {
    CsrfToken generateToken = this.repository.generateToken(new MockServerHttpExchange(request, response));
    assertThat(generateToken).isNotNull();
    assertThat(generateToken.getHeaderName()).isEqualTo(CookieCsrfTokenRepository.DEFAULT_CSRF_HEADER_NAME);
    assertThat(generateToken.getParameterName()).isEqualTo(CookieCsrfTokenRepository.DEFAULT_CSRF_PARAMETER_NAME);
    assertThat(generateToken.getToken()).isNotEmpty();
  }

  @Test
  void generateTokenCustom() {
    String headerName = "headerName";
    String parameterName = "paramName";
    this.repository.setHeaderName(headerName);
    this.repository.setParameterName(parameterName);
    CsrfToken generateToken = this.repository.generateToken(new MockServerHttpExchange(request, response));
    assertThat(generateToken).isNotNull();
    assertThat(generateToken.getHeaderName()).isEqualTo(headerName);
    assertThat(generateToken.getParameterName()).isEqualTo(parameterName);
    assertThat(generateToken.getToken()).isNotEmpty();
  }

  @Test
  void saveTokenUsesApplicationPathUnlessExplicitlyConfigured() {
    MockServerHttpExchange exchange = get("/app/login").buildContext("/app");
    this.repository.saveToken(this.repository.generateToken(exchange), exchange);
    assertThat(exchange.getResponse().getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME).getPath())
            .isEqualTo("/app");
    this.repository.setCookiePath("/custom");
    MockServerHttpExchange next = get("/app/logout").buildContext("/app");
    this.repository.saveToken(null, next);
    assertThat(next.getResponse().getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME).getPath())
            .isEqualTo("/custom");
  }

  @Test
  void saveToken() {
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.getMaxAge()).isEqualTo(-1);
    assertThat(tokenCookie.getName()).isEqualTo(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.getSecure()).isEqualTo(this.request.isSecure());
    assertThat(tokenCookie.getValue()).isEqualTo(token.getToken());
    assertThat(tokenCookie.isHttpOnly()).isTrue();
  }

  @Test
  void saveTokenShouldUseResponseAddCookie() {
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    MockResponse spyResponse = spy(this.response);
    this.repository.saveToken(token, new MockServerHttpExchange(this.request, spyResponse));
    verify(spyResponse).addCookie(any(Cookie.class));
  }

  @Test
  void saveTokenSecure() {
    this.request.setSecure(true);
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.getSecure()).isTrue();
  }

  @Test
  void saveTokenSecureFlagTrue() {
    this.request.setSecure(false);
    this.repository.setCookieCustomizer((cookie) -> cookie.secure(Boolean.TRUE));
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.getSecure()).isTrue();
  }

  @Test
  void saveTokenSecureFlagTrueUsingCustomizer() {
    this.request.setSecure(false);
    this.repository.setCookieCustomizer((customizer) -> customizer.secure(Boolean.TRUE));
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.getSecure()).isTrue();
  }

  @Test
  void saveTokenSecureFlagFalse() {
    this.request.setSecure(true);
    this.repository.setCookieCustomizer((cookie) -> cookie.secure(Boolean.FALSE));
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.getSecure()).isFalse();
  }

  @Test
  void saveTokenSecureFlagFalseUsingCustomizer() {
    this.request.setSecure(true);
    this.repository.setCookieCustomizer((customizer) -> customizer.secure(Boolean.FALSE));
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.getSecure()).isFalse();
  }

  @Test
  void saveTokenNull() {
    this.request.setSecure(true);
    this.repository.saveToken(null, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.getMaxAge()).isZero();
    assertThat(tokenCookie.getName()).isEqualTo(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.getSecure()).isEqualTo(this.request.isSecure());
    assertThat(tokenCookie.getValue()).isEmpty();
  }

  @Test
  void saveTokenHttpOnlyTrue() {
    this.repository.setCookieCustomizer((cookie) -> cookie.httpOnly(true));
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    CsrfToken token = this.repository.generateToken(context);
    this.repository.saveToken(token, context);
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.isHttpOnly()).isTrue();
  }

  @Test
  void saveTokenHttpOnlyTrueUsingCustomizer() {
    this.repository.setCookieCustomizer((customizer) -> customizer.httpOnly(true));
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    CsrfToken token = this.repository.generateToken(context);
    this.repository.saveToken(token, context);
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.isHttpOnly()).isTrue();
  }

  @Test
  void saveTokenHttpOnlyFalse() {
    this.repository.setCookieCustomizer((cookie) -> cookie.httpOnly(false));
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.isHttpOnly()).isFalse();
  }

  @Test
  void saveTokenHttpOnlyFalseUsingCustomizer() {
    this.repository.setCookieCustomizer((customizer) -> customizer.httpOnly(false));
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.isHttpOnly()).isFalse();
  }

  @Test
  void saveTokenWithHttpOnlyFalse() {
    this.repository = CookieCsrfTokenRepository.withHttpOnlyFalse();
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.isHttpOnly()).isFalse();
  }

  @Test
  void saveTokenCustomPath() {
    String customPath = "/custompath";
    this.repository.setCookiePath(customPath);
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.getPath()).isEqualTo(this.repository.getCookiePath());
  }

  @Test
  void saveTokenEmptyCustomPath() {
    String customPath = "";
    this.repository.setCookiePath(customPath);
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
  }

  @Test
  void saveTokenNullCustomPath() {
    String customPath = null;
    this.repository.setCookiePath(customPath);
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
  }

  @Test
  void saveTokenWithCookieDomain() {
    String domainName = "example.com";
    this.repository.setCookieCustomizer((cookie) -> cookie.domain(domainName));
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.getDomain()).isEqualTo(domainName);
  }

  @Test
  void saveTokenWithCookieDomainUsingCustomizer() {
    String domainName = "example.com";
    this.repository.setCookieCustomizer((customizer) -> customizer.domain(domainName));
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.getDomain()).isEqualTo(domainName);
  }

  @Test
  void saveTokenWithCookieMaxAge() {
    int maxAge = 1200;
    this.repository.setCookieCustomizer((cookie) -> cookie.maxAge(maxAge));
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.getMaxAge()).isEqualTo(maxAge);
  }

  @Test
  void saveTokenWithCookieMaxAgeUsingCustomizer() {
    int maxAge = 1200;
    this.repository.setCookieCustomizer((customizer) -> customizer.maxAge(maxAge));
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.getMaxAge()).isEqualTo(maxAge);
  }

  @Test
  void saveTokenWithSameSiteNull() {
    String sameSitePolicy = null;
    this.repository.setCookieCustomizer((customizer) -> customizer.sameSite(sameSitePolicy));
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.getAttribute("SameSite")).isNull();
  }

  @Test
  void saveTokenWithSameSiteStrict() {
    String sameSitePolicy = "Strict";
    this.repository.setCookieCustomizer((customizer) -> customizer.sameSite(sameSitePolicy));
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.getAttribute("SameSite")).isEqualTo(sameSitePolicy);
  }

  @Test
  void saveTokenWithSameSiteLax() {
    String sameSitePolicy = "Lax";
    this.repository.setCookieCustomizer((customizer) -> customizer.sameSite(sameSitePolicy));
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.getAttribute("SameSite")).isEqualTo(sameSitePolicy);
  }

  // gh-13075
  @Test
  void saveTokenWithExistingSetCookieThenDoesNotOverwrite() {
    this.response.setHeader(HttpHeaders.SET_COOKIE, "MyCookie=test");
    this.repository = new CookieCsrfTokenRepository();
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    assertThat(this.response.getCookie("MyCookie")).isNotNull();
    assertThat(this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME)).isNotNull();
  }

  @Test
  void loadTokenNoCookiesNull() {
    assertThat(this.repository.loadToken(new MockServerHttpExchange(request, response))).isNull();
  }

  @Test
  void loadTokenCookieIncorrectNameNull() {
    this.request.setCookies(new Cookie("other", "name"));
    assertThat(this.repository.loadToken(new MockServerHttpExchange(request, response))).isNull();
  }

  @Test
  void loadTokenCookieValueEmptyString() {
    this.request.setCookies(new Cookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME, ""));
    assertThat(this.repository.loadToken(new MockServerHttpExchange(request, response))).isNull();
  }

  @Test
  void loadToken() {
    CsrfToken generateToken = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.request
            .setCookies(new Cookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME, generateToken.getToken()));
    CsrfToken loadToken = this.repository.loadToken(new MockServerHttpExchange(request, response));
    assertThat(loadToken).isNotNull();
    assertThat(loadToken.getHeaderName()).isEqualTo(generateToken.getHeaderName());
    assertThat(loadToken.getParameterName()).isEqualTo(generateToken.getParameterName());
    assertThat(loadToken.getToken()).isNotEmpty();
  }

  @Test
  void loadTokenCustom() {
    String cookieName = "cookieName";
    String value = "value";
    String headerName = "headerName";
    String parameterName = "paramName";
    this.repository.setHeaderName(headerName);
    this.repository.setParameterName(parameterName);
    this.repository.setCookieName(cookieName);
    this.request.setCookies(new Cookie(cookieName, value));
    CsrfToken loadToken = this.repository.loadToken(new MockServerHttpExchange(request, response));
    assertThat(loadToken).isNotNull();
    assertThat(loadToken.getHeaderName()).isEqualTo(headerName);
    assertThat(loadToken.getParameterName()).isEqualTo(parameterName);
    assertThat(loadToken.getToken()).isEqualTo(value);
  }

  @Test
  void loadDeferredTokenWhenDoesNotExistThenGeneratedAndSaved() {
    DeferredCsrfToken deferredCsrfToken = this.repository.loadDeferredToken(new MockServerHttpExchange(request, response));
    CsrfToken csrfToken = deferredCsrfToken.get();
    assertThat(csrfToken).isNotNull();
    assertThat(deferredCsrfToken.isGenerated()).isTrue();
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie).isNotNull();
    assertThat(tokenCookie.getMaxAge()).isEqualTo(-1);
    assertThat(tokenCookie.getName()).isEqualTo(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie.getSecure()).isEqualTo(this.request.isSecure());
    assertThat(tokenCookie.getValue()).isEqualTo(csrfToken.getToken());
    assertThat(tokenCookie.isHttpOnly()).isEqualTo(true);
  }

  @Test
  void loadDeferredTokenWhenExistsAndNullSavedThenGeneratedAndSaved() {
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    CsrfToken generatedToken = this.repository.generateToken(context);
    this.request
            .setCookies(new Cookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME, generatedToken.getToken()));
    this.repository.saveToken(null, context);
    DeferredCsrfToken deferredCsrfToken = this.repository.loadDeferredToken(context);
    CsrfToken csrfToken = deferredCsrfToken.get();
    assertThat(csrfToken).isNotNull();
    assertThat(generatedToken).isNotEqualTo(csrfToken);
    assertThat(deferredCsrfToken.isGenerated()).isTrue();
  }

  @Test
  void loadDeferredTokenWhenExistsAndNullSavedAndNonNullSavedThenLoaded() {
    MockServerHttpExchange context1 = new MockServerHttpExchange(request, response);
    CsrfToken generatedToken = this.repository.generateToken(context1);
    this.request.setCookies(new Cookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME, generatedToken.getToken()));
    MockServerHttpExchange context = context1;
    this.repository.saveToken(null, context);
    this.repository.saveToken(generatedToken, context);
    DeferredCsrfToken deferredCsrfToken = this.repository.loadDeferredToken(context);
    CsrfToken csrfToken = deferredCsrfToken.get();
    assertThatCsrfToken(csrfToken).isEqualTo(generatedToken);
    assertThat(deferredCsrfToken.isGenerated()).isFalse();
  }

  @Test
  void loadDeferredTokenWhenExistsThenLoaded() {
    CsrfToken generatedToken = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.request
            .setCookies(new Cookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME, generatedToken.getToken()));
    DeferredCsrfToken deferredCsrfToken = this.repository.loadDeferredToken(new MockServerHttpExchange(request, response));
    CsrfToken csrfToken = deferredCsrfToken.get();
    assertThatCsrfToken(csrfToken).isEqualTo(generatedToken);
    assertThat(deferredCsrfToken.isGenerated()).isFalse();
  }

  @Test
  void cookieCustomizer() {
    String domainName = "example.com";
    String customPath = "/custompath";
    String sameSitePolicy = "Strict";
    this.repository.setCookieCustomizer((customizer) -> {
      customizer.domain(domainName);
      customizer.secure(false);
      customizer.path(customPath);
      customizer.sameSite(sameSitePolicy);
    });
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    CsrfToken token = this.repository.generateToken(context);
    this.repository.saveToken(token, context);
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie).isNotNull();
    assertThat(tokenCookie.getMaxAge()).isEqualTo(-1);
    assertThat(tokenCookie.getDomain()).isEqualTo(domainName);
    assertThat(tokenCookie.getPath()).isEqualTo(customPath);
    assertThat(tokenCookie.isHttpOnly()).isEqualTo(Boolean.TRUE);
    assertThat(tokenCookie.getAttribute("SameSite")).isEqualTo(sameSitePolicy);
  }

  // gh-13659
  @Test
  void withHttpOnlyFalseWhenCookieCustomizerThenStillDefaultsToFalse() {
    CookieCsrfTokenRepository repository = CookieCsrfTokenRepository.withHttpOnlyFalse();
    repository.setCookieCustomizer((customizer) -> customizer.maxAge(1000));
    CsrfToken token = repository.generateToken(new MockServerHttpExchange(request, response));
    repository.saveToken(token, new MockServerHttpExchange(request, response));
    Cookie tokenCookie = this.response.getCookie(CookieCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME);
    assertThat(tokenCookie).isNotNull();
    assertThat(tokenCookie.getMaxAge()).isEqualTo(1000);
    assertThat(tokenCookie.isHttpOnly()).isEqualTo(Boolean.FALSE);
  }

  @Test
  void saveTokenWhenSameSiteIsStrictThenAddsCookie() {
    MockResponse response = mock(MockResponse.class);
    this.repository.setCookieCustomizer((builder) -> builder.sameSite("Strict"));
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    verify(response).addCookie(any(Cookie.class));
    verify(response, never()).addHeader(any(), any());
  }

  @Test
  void saveTokenWhenNoSameSiteThenUsesAddCookie() {
    MockResponse response = mock(MockResponse.class);
    CsrfToken token = this.repository.generateToken(new MockServerHttpExchange(request, response));
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    verify(response).addCookie(any(Cookie.class));
    verify(response, never()).addHeader(any(), any());
    response = mock(MockResponse.class);
    this.repository.saveToken(token, new MockServerHttpExchange(request, response));
    verify(response).addCookie(any(Cookie.class));
    verify(response, never()).addHeader(any(), any());
  }

  @Test
  void setCookieNameNullIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.repository.setCookieName(null));
  }

  @Test
  void setParameterNameNullIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.repository.setParameterName(null));
  }

  @Test
  void setHeaderNameNullIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.repository.setHeaderName(null));
  }

}
