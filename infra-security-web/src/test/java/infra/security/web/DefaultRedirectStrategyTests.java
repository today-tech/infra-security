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

package infra.security.web;

import org.junit.jupiter.api.Test;

import infra.http.HttpStatus;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static infra.security.web.TestMockHttpRequests.get;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Luke Taylor
 * @author Mark Chesney
 */
public class DefaultRedirectStrategyTests {

  @Test
  void redirectsWithinApplicationAndPreservesQueryAndFragment() throws Exception {
    MockServerHttpExchange exchange = get("/edge%20app/secure").buildContext("/edge%20app");
    new DefaultRedirectStrategy().sendRedirect(exchange, "/login?next=%2Forders#form");
    assertThat(exchange.getResponse().getRedirectedUrl()).isEqualTo("/edge%20app/login?next=%2Forders#form");
  }

  @Test
  void absoluteAndContextRelativeTargetsDoNotGainAnotherPrefix() throws Exception {
    DefaultRedirectStrategy strategy = new DefaultRedirectStrategy();
    MockServerHttpExchange exchange = get("/app/secure").buildContext("/app");
    strategy.sendRedirect(exchange, "https://example.org/app/login");
    assertThat(exchange.getResponse().getRedirectedUrl()).isEqualTo("https://example.org/app/login");
    strategy.setContextRelative(true);
    exchange = get("/app/secure").buildContext("/app");
    strategy.sendRedirect(exchange, "/login");
    assertThat(exchange.getResponse().getRedirectedUrl()).isEqualTo("/login");
  }

  @Test
  public void contextRelativeUrlWithContextNameInHostnameIsHandledCorrectly() throws Exception {
    DefaultRedirectStrategy rds = new DefaultRedirectStrategy();
    rds.setContextRelative(true);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    rds.sendRedirect(new MockServerHttpExchange(request, response), "https://xx/remainder");
    assertThat(response.getRedirectedUrl()).isEqualTo("xx/remainder");
  }

  @Test
  public void contextRelativeUrlWithMultipleSchemesInHostnameIsHandledCorrectly() throws Exception {
    DefaultRedirectStrategy rds = new DefaultRedirectStrategy();
    rds.setContextRelative(true);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    rds.sendRedirect(new MockServerHttpExchange(request, response), "https://https://context.blah.com/context/remainder");
    assertThat(response.getRedirectedUrl()).isEqualTo("context.blah.com/context/remainder");
  }

  @Test
  public void statusCodeIsHandledCorrectly() throws Exception {
    // given
    DefaultRedirectStrategy redirectStrategy = new DefaultRedirectStrategy();
    redirectStrategy.setStatusCode(HttpStatus.TEMPORARY_REDIRECT);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();

    // when
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    redirectStrategy.sendRedirect(context, "/requested");

    assertThat(response.getRedirectedUrl()).isEqualTo("/requested");
    assertThat(response.getStatus()).isEqualTo(307);
  }

}
