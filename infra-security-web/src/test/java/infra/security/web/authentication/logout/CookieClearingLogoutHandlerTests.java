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

package infra.security.web.authentication.logout;

import org.junit.jupiter.api.Test;

import infra.http.ResponseCookie;
import infra.security.core.Authentication;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;
import infra.web.mock.api.Cookie;

import static infra.security.web.TestMockHttpRequests.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * @author Luke Taylor
 * @author Onur Kagan Ozcan
 */
public class CookieClearingLogoutHandlerTests {

  @Test
  void logoutClearsNamedCookieAtApplicationPath() {
    MockServerHttpExchange exchange = get("/app/logout").buildContext("/app");
    new CookieClearingLogoutHandler("session").logout(exchange, null);
    Cookie cookie = exchange.getResponse().getCookie("session");
    assertThat(cookie.getPath()).isEqualTo("/app");
    assertThat(cookie.getMaxAge()).isZero();
  }

  @Test
  public void emptyContextRootIsConverted() {
    MockResponse response = new MockResponse();
    MockRequest request = new MockRequest();
    CookieClearingLogoutHandler handler = new CookieClearingLogoutHandler("my_cookie");
    handler.logout(new MockServerHttpExchange(request, response), mock(Authentication.class));
    assertThat(response.getCookies()).hasSize(1);
    for (Cookie c : response.getCookies()) {
      assertThat(c.getPath()).isEqualTo("/");
      assertThat(c.getMaxAge()).isZero();
    }
  }

  @Test
  public void configuredCookiesAreCleared() {
    MockResponse response = new MockResponse();
    MockRequest request = new MockRequest();
    CookieClearingLogoutHandler handler = new CookieClearingLogoutHandler("my_cookie", "my_cookie_too");
    handler.logout(new MockServerHttpExchange(request, response), mock(Authentication.class));
    assertThat(response.getCookies()).hasSize(2);
    for (Cookie c : response.getCookies()) {
      assertThat(c.getPath()).isEqualTo("/");
      assertThat(c.getMaxAge()).isZero();
    }
  }

  @Test
  public void configuredCookieIsSecure() {
    MockResponse response = new MockResponse();
    MockRequest request = new MockRequest();
    request.setSecure(true);
    CookieClearingLogoutHandler handler = new CookieClearingLogoutHandler("my_cookie");
    handler.logout(new MockServerHttpExchange(request, response), mock(Authentication.class));
    assertThat(response.getCookies()).hasSize(1);
    assertThat(response.getCookies()[0].getSecure()).isTrue();
  }

  @Test
  public void configuredCookieIsNotSecure() {
    MockResponse response = new MockResponse();
    MockRequest request = new MockRequest();
    request.setSecure(false);
    CookieClearingLogoutHandler handler = new CookieClearingLogoutHandler("my_cookie");
    handler.logout(new MockServerHttpExchange(request, response), mock(Authentication.class));
    assertThat(response.getCookies()).hasSize(1);
    assertThat(response.getCookies()[0].getSecure()).isFalse();
  }

  @Test
  public void passedInCookiesAreCleared() {
    MockResponse response = new MockResponse();
    MockRequest request = new MockRequest();
    ResponseCookie cookie1 = ResponseCookie.builder("my_cookie")
            .path("/foo")
            .maxAge(0)
            .build();
    ResponseCookie cookie2 = ResponseCookie.builder("my_cookie_too")
            .path("/foo")
            .maxAge(0)
            .build();

    CookieClearingLogoutHandler handler = new CookieClearingLogoutHandler(cookie1, cookie2);
    handler.logout(new MockServerHttpExchange(request, response), mock(Authentication.class));
    assertThat(response.getCookies()).hasSize(2);
    for (Cookie c : response.getCookies()) {
      assertThat(c.getPath()).isEqualTo("/foo");
      assertThat(c.getMaxAge()).isZero();
    }
  }

}
