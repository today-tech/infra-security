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
import org.junit.jupiter.api.Test;

import java.util.Collection;
import java.util.List;
import java.util.Locale;

import infra.http.HttpCookie;
import infra.http.HttpHeaders;
import infra.http.HttpMethod;
import infra.util.MultiValueMap;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

/**
 * @author Luke Taylor
 * @author Eddú Meléndez
 */
public class HttpSessionRequestCacheTests {

  @Test
  public void originalGetRequestDoesntMatchIncomingPost() {
    HttpSessionRequestCache cache = new HttpSessionRequestCache();
    MockRequest request = new MockRequest("GET", "/destination");
    MockResponse response = new MockResponse();
    cache.saveRequest(new MockServerHttpExchange(request, response));
    assertThat(request.getSession().getAttribute(HttpSessionRequestCache.SAVED_REQUEST)).isNotNull();
    assertThat(cache.getRequest(new MockServerHttpExchange(request, response))).isNotNull();
    MockRequest newRequest = new MockRequest("POST", "/destination");
    newRequest.setSession(request.getSession());
    assertThat(cache.getMatchingRequest(new MockServerHttpExchange(newRequest, response))).isNull();
  }

  @Test
  public void requestMatcherDefinesCorrectSubsetOfCachedRequests() {
    HttpSessionRequestCache cache = new HttpSessionRequestCache();
    cache.setRequestMatcher((request) -> request.getMethod().equals("GET"));
    MockRequest request = new MockRequest("POST", "/destination");
    MockResponse response = new MockResponse();
    cache.saveRequest(new MockServerHttpExchange(request, response));
    assertThat(cache.getRequest(new MockServerHttpExchange(request, response))).isNull();
    assertThat(cache.getRequest(new MockServerHttpExchange())).isNull();
    assertThat(cache.getMatchingRequest(new MockServerHttpExchange(request, response))).isNull();
  }

  // SEC-2246
  @Test
  public void getRequestCustomNoClassCastException() {
    MockRequest request = new MockRequest("POST", "/destination");
    MockResponse response = new MockResponse();
    HttpSessionRequestCache cache = new HttpSessionRequestCache() {
      @Override
      public void saveRequest(ServerHttpExchange request) {
        request.getSession()
                .setAttribute(SAVED_REQUEST, new CustomSavedRequest(new DefaultSavedRequest(request)));
      }
    };
    cache.saveRequest(new MockServerHttpExchange(request, response));
    cache.saveRequest(new MockServerHttpExchange(request, response));
    assertThat(cache.getRequest(new MockServerHttpExchange(request, response))).isInstanceOf(CustomSavedRequest.class);
  }

  @Test
  public void testCustomSessionAttrName() {
    HttpSessionRequestCache cache = new HttpSessionRequestCache();
    cache.setSessionAttrName("CUSTOM_SAVED_REQUEST");
    MockRequest request = new MockRequest("GET", "/destination");
    MockResponse response = new MockResponse();
    cache.saveRequest(new MockServerHttpExchange(request, response));
    assertThat(request.getSession().getAttribute(HttpSessionRequestCache.SAVED_REQUEST)).isNull();
    assertThat(request.getSession().getAttribute("CUSTOM_SAVED_REQUEST")).isNotNull();
  }

  @Test
  public void getMatchingRequestWhenMatchingRequestParameterNameSetThenSessionNotAccessed() {
    HttpSessionRequestCache cache = new HttpSessionRequestCache();
    cache.setMatchingRequestParameterName("success");
    var request = spy(new MockRequest());
    ServerHttpExchange matchingRequest = cache.getMatchingRequest(new MockServerHttpExchange(request));
    assertThat(matchingRequest).isNull();
    verify(request, never()).getSession();
    verify(request, never()).getSession(anyBoolean());
  }

  @Test
  public void getMatchingRequestWhenMatchingRequestParameterNameSetAndParameterExistThenLookedUp() {
    MockRequest request = new MockRequest();
    HttpSessionRequestCache cache = new HttpSessionRequestCache();
    cache.setMatchingRequestParameterName("success");
    cache.saveRequest(new MockServerHttpExchange(request));
    MockRequest requestToMatch = new MockRequest();
    requestToMatch.setQueryString("success"); // gh-12665
    requestToMatch.setSession(request.getSession());
    ServerHttpExchange matchingRequest = cache.getMatchingRequest(new MockServerHttpExchange(requestToMatch, new MockResponse()));
    assertThat(matchingRequest).isNotNull();
  }

  // gh-12665
  @Test
  public void getMatchingRequestWhenMatchingRequestParameterNameSetAndParameterExistAndQueryThenLookedUp() {
    MockRequest request = new MockRequest();
    request.setQueryString("param=true");
    HttpSessionRequestCache cache = new HttpSessionRequestCache();
    cache.setMatchingRequestParameterName("success");
    cache.saveRequest(new MockServerHttpExchange(request));
    MockRequest requestToMatch = new MockRequest();
    requestToMatch.setQueryString("param=true&success");
    requestToMatch.setSession(request.getSession());
    ServerHttpExchange matchingRequest = cache.getMatchingRequest(new MockServerHttpExchange(requestToMatch));
    assertThat(matchingRequest).isNotNull();
  }

  @Test
  public void getMatchingRequestWhenMatchesThenRemoved() {
    MockRequest request = new MockRequest();
    HttpSessionRequestCache cache = new HttpSessionRequestCache();
    cache.setMatchingRequestParameterName("success");
    cache.saveRequest(new MockServerHttpExchange(request));
    assertThat(request.getSession().getAttribute(HttpSessionRequestCache.SAVED_REQUEST)).isNotNull();
    MockRequest requestToMatch = new MockRequest();
    requestToMatch.setQueryString("success");
    requestToMatch.setSession(request.getSession());
    ServerHttpExchange matchingRequest = cache.getMatchingRequest(new MockServerHttpExchange(requestToMatch));
    assertThat(matchingRequest).isNotNull();
    assertThat(request.getSession().getAttribute(HttpSessionRequestCache.SAVED_REQUEST)).isNull();
  }

  // gh-16656
  @Test
  public void getMatchingRequestWhenMatchingRequestPathContainsPercentSignThenLookedUp() {
    MockRequest request = new MockRequest();
    HttpSessionRequestCache cache = new HttpSessionRequestCache();
    cache.saveRequest(new MockServerHttpExchange(request));
    MockRequest requestToMatch = new MockRequest();
    requestToMatch.setQueryString("continue");
    requestToMatch.setSession(request.getSession());
    ServerHttpExchange matchingRequest = cache.getMatchingRequest(new MockServerHttpExchange(requestToMatch));
    assertThat(matchingRequest).isNotNull();
  }

  private static final class CustomSavedRequest implements SavedRequest {

    private final SavedRequest delegate;

    private CustomSavedRequest(SavedRequest delegate) {
      this.delegate = delegate;
    }

    @Override
    public String getRedirectUrl() {
      return this.delegate.getRedirectUrl();
    }

    @Override
    public List<HttpCookie> getCookies() {
      return this.delegate.getCookies();
    }

    @Override
    public HttpMethod getMethod() {
      return this.delegate.getMethod();
    }

    @Override
    public List<Locale> getLocales() {
      return this.delegate.getLocales();
    }

    @Override
    public @Nullable List<String> getParameterValues(String name) {
      return this.delegate.getParameterValues(name);
    }

    @Override
    public MultiValueMap<String, String> getParameterMap() {
      return this.delegate.getParameterMap();
    }

    @Override
    public List<String> getHeaderValues(String name) {
      return delegate.getHeaderValues(name);
    }

    @Override
    public Collection<String> getHeaderNames() {
      return delegate.getHeaderNames();
    }

    @Override
    public HttpHeaders getHeaders() {
      return delegate.getHeaders();
    }

    private static final long serialVersionUID = 2426831999233621470L;

  }

}
