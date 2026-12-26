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

package infra.security.cas.web;

import org.junit.jupiter.api.Test;

import infra.http.HttpStatus;
import infra.security.cas.ServiceProperties;
import infra.security.web.savedrequest.RequestCache;
import infra.web.FilterChain;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link CasGatewayAuthenticationRedirectFilter}.
 *
 * @author Jerome LELEU
 * @author Marcus da Coregio
 */
public class CasGatewayAuthenticationRedirectFilterTests {

  private static final String CAS_LOGIN_URL = "http://mycasserver/login";

  CasGatewayAuthenticationRedirectFilter filter = new CasGatewayAuthenticationRedirectFilter(CAS_LOGIN_URL,
          serviceProperties());

  @Test
  void doFilterWhenMatchesThenSavesRequestAndSavesAttributeAndSendRedirect() throws Exception {
    RequestCache requestCache = mock();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    this.filter.setRequestMatcher((req) -> true);
    this.filter.setRequestCache(requestCache);
    this.filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain());
    assertThat(response.getStatus()).isEqualTo(HttpStatus.FOUND.value());
    assertThat(response.getHeader("Location"))
            .isEqualTo("http://mycasserver/login?service=http%3A%2F%2Flocalhost%2Flogin%2Fcas&gateway=true");
    verify(requestCache).saveRequest(new MockServerHttpExchange(request, response));
  }

  @Test
  void doFilterWhenNotMatchThenContinueFilter() throws Exception {
    this.filter.setRequestMatcher((req) -> false);
    FilterChain chain = mock();
    this.filter.doFilter(new MockServerHttpExchange(), chain);
    verify(chain).doFilter(any());
  }

  @Test
  void doFilterWhenSendRenewTrueThenIgnores() throws Exception {
    ServiceProperties serviceProperties = serviceProperties();
    serviceProperties.setSendRenew(true);
    this.filter = new CasGatewayAuthenticationRedirectFilter(CAS_LOGIN_URL, serviceProperties);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    this.filter.setRequestMatcher((req) -> true);
    this.filter.doFilter(new MockServerHttpExchange(request, response), new MockFilterChain());
    assertThat(response.getStatus()).isEqualTo(HttpStatus.FOUND.value());
    assertThat(response.getHeader("Location"))
            .isEqualTo("http://mycasserver/login?service=http%3A%2F%2Flocalhost%2Flogin%2Fcas&gateway=true");
  }

  private static ServiceProperties serviceProperties() {
    ServiceProperties serviceProperties = new ServiceProperties();
    serviceProperties.setService("http://localhost/login/cas");
    return serviceProperties;
  }

}
