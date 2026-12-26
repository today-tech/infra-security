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

import org.junit.jupiter.api.Test;

import java.util.Base64;

import infra.web.mock.MockFilterChain;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;
import infra.web.mock.api.Cookie;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

public class RequestCacheAwareFilterTests {

  @Test
  public void doFilterWhenHttpSessionRequestCacheConfiguredThenSavedRequestRemovedAfterMatch() throws Exception {
    MockRequest request = new MockRequest("POST", "/destination");
    MockResponse response = new MockResponse();
    RequestCache requestCache = mock(RequestCache.class);
    RequestCacheAwareFilter filter = new RequestCacheAwareFilter(requestCache);
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    given(requestCache.getMatchingRequest(context)).willReturn(context);
    filter.doFilter(context, new MockFilterChain());
    verify(requestCache).getMatchingRequest(context);
  }

  @Test
  public void doFilterWhenCookieRequestCacheConfiguredThenExpiredSavedRequestCookieSetAfterMatch() throws Exception {
    CookieRequestCache cache = new CookieRequestCache();
    RequestCacheAwareFilter filter = new RequestCacheAwareFilter(cache);
    MockRequest request = new MockRequest();
    request.setServerName("abc.com");
    request.setRequestURI("/destination");
    request.setScheme("https");
    request.setServerPort(443);
    request.setSecure(true);
    String encodedRedirectUrl = Base64.getEncoder().encodeToString("https://abc.com/destination".getBytes());
    Cookie savedRequest = new Cookie("REDIRECT_URI", encodedRedirectUrl);
    savedRequest.setMaxAge(-1);
    savedRequest.setSecure(request.isSecure());
    savedRequest.setPath("/");
    savedRequest.setHttpOnly(true);
    request.setCookies(savedRequest);
    MockResponse response = new MockResponse();
    filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain());
    Cookie expiredCookie = response.getCookie("REDIRECT_URI");
    assertThat(expiredCookie).isNotNull();
    assertThat(expiredCookie.getValue()).isEmpty();
    assertThat(expiredCookie.getMaxAge()).isZero();
  }

}
