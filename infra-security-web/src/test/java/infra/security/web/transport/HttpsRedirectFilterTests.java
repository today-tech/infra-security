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

package infra.security.web.transport;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import infra.http.HttpHeaders;
import infra.security.web.PortMapper;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;
import infra.web.util.UriComponents;
import infra.web.util.UriComponentsBuilder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link HttpsRedirectFilter}
 *
 * @author Josh Cummings
 */
@ExtendWith(MockitoExtension.class)
public class HttpsRedirectFilterTests {

  HttpsRedirectFilter filter;

  @Mock
  FilterChain chain;

  @BeforeEach
  public void configureFilter() {
    this.filter = new HttpsRedirectFilter();
  }

  @Test
  public void filterWhenRequestIsInsecureThenRedirects() throws Exception {
    MockServerHttpExchange request = get("http://localhost");
    this.filter.doFilter(request, this.chain);
    assertThat(statusCode(request.response)).isEqualTo(302);
    assertThat(redirectedUrl(request.response)).isEqualTo("https://localhost");
  }

  @Test
  public void filterWhenExchangeIsSecureThenNoRedirect() throws Exception {
    MockServerHttpExchange request = get("https://localhost");
    this.filter.doFilter(request, this.chain);
    assertThat(statusCode(request.response)).isEqualTo(200);
  }

  @Test
  public void filterWhenExchangeMismatchesThenNoRedirect() throws Exception {
    RequestMatcher matcher = mock(RequestMatcher.class);
    this.filter.setRequestMatcher(matcher);
    MockServerHttpExchange request = get("http://localhost:8080");
    this.filter.doFilter(request, this.chain);
    assertThat(statusCode(request.response)).isEqualTo(200);
  }

  @Test
  public void filterWhenExchangeMatchesAndRequestIsInsecureThenRedirects() throws Exception {
    RequestMatcher matcher = mock(RequestMatcher.class);
    given(matcher.matches(any())).willReturn(true);
    this.filter.setRequestMatcher(matcher);
    MockServerHttpExchange request = get("http://localhost:8080");
    this.filter.doFilter(request, this.chain);
    assertThat(statusCode(request.response)).isEqualTo(302);
    assertThat(redirectedUrl(request.response)).isEqualTo("https://localhost:8443");
    verify(matcher).matches(any(ServerHttpExchange.class));
  }

  @Test
  public void filterWhenRequestIsInsecureThenPortMapperRemapsPort() throws Exception {
    PortMapper portMapper = mock(PortMapper.class);
    given(portMapper.lookupHttpsPort(314)).willReturn(159);
    this.filter.setPortMapper(portMapper);
    MockServerHttpExchange request = get("http://localhost:314");
    this.filter.doFilter(request, this.chain);
    assertThat(statusCode(request.response)).isEqualTo(302);
    assertThat(redirectedUrl(request.response)).isEqualTo("https://localhost:159");
    verify(portMapper).lookupHttpsPort(314);
  }

  @Test
  public void filterWhenRequestIsInsecureAndNoPortMappingThenThrowsIllegalState() {
    MockServerHttpExchange request = get("http://localhost:1234");
    assertThatIllegalStateException().isThrownBy(() -> this.filter.doFilter(request, this.chain));
  }

  @Test
  public void filterWhenInsecureRequestHasAPathThenRedirects() throws Exception {
    MockServerHttpExchange request = get("http://localhost:8080/path/page.html?query=string");
    this.filter.doFilter(request, this.chain);
    assertThat(statusCode(request.response)).isEqualTo(302);
    assertThat(redirectedUrl(request.response)).isEqualTo("https://localhost:8443/path/page.html?query=string");
  }

  @Test
  public void setRequiresTransportSecurityMatcherWhenSetWithNullValueThenThrowsIllegalArgument() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setRequestMatcher(null));
  }

  @Test
  public void setPortMapperWhenSetWithNullValueThenThrowsIllegalArgument() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.filter.setPortMapper(null));
  }

  private String redirectedUrl(MockResponse response) {
    return response.getHeader(HttpHeaders.LOCATION);
  }

  private int statusCode(MockResponse response) {
    return response.getStatus();
  }

  private MockServerHttpExchange get(String uri) {
    UriComponents components = UriComponentsBuilder.forURIString(uri).build();
    MockRequest request = new MockRequest("GET", components.getPath());
    request.setQueryString(components.getQuery());
    if (components.getScheme() != null) {
      request.setScheme(components.getScheme());
    }
    int port = components.getPort();
    if (port != -1) {
      request.setServerPort(port);
    }
    return new MockServerHttpExchange(request, ok());
  }

  private MockResponse ok() {
    MockResponse response = new MockResponse();
    response.setStatus(200);
    return response;
  }

}
