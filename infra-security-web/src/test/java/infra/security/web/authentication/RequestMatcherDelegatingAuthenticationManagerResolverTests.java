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

package infra.security.web.authentication;

import org.junit.jupiter.api.Test;

import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.AuthenticationServiceException;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;

import static infra.security.web.servlet.TestMockHttpServletRequests.get;
import static infra.security.web.servlet.util.matcher.PathPatternRequestMatcher.pathPattern;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.Mockito.mock;

/**
 * Tests for {@link RequestMatcherDelegatingAuthenticationManagerResolverTests}
 *
 * @author Josh Cummings
 */
public class RequestMatcherDelegatingAuthenticationManagerResolverTests {

  private AuthenticationManager one = mock(AuthenticationManager.class);

  private AuthenticationManager two = mock(AuthenticationManager.class);

  @Test
  public void resolveWhenMatchesThenReturnsAuthenticationManager() {
    RequestMatcherDelegatingAuthenticationManagerResolver resolver = RequestMatcherDelegatingAuthenticationManagerResolver
            .builder()
            .add(pathPattern("/one/**"), this.one)
            .add(pathPattern("/two/**"), this.two)
            .build();

    MockRequest request = get("/one/location").build();
    assertThat(resolver.resolve(new MockServerHttpExchange(request))).isEqualTo(this.one);
  }

  @Test
  public void resolveWhenDoesNotMatchThenReturnsDefaultAuthenticationManager() {
    RequestMatcherDelegatingAuthenticationManagerResolver resolver = RequestMatcherDelegatingAuthenticationManagerResolver
            .builder()
            .add(pathPattern("/one/**"), this.one)
            .add(pathPattern("/two/**"), this.two)
            .build();

    MockRequest request = new MockRequest("GET", "/wrong/location");
    AuthenticationManager authenticationManager = resolver.resolve(new MockServerHttpExchange(request));

    Authentication authentication = new TestingAuthenticationToken("principal", "creds");
    assertThatExceptionOfType(AuthenticationServiceException.class)
            .isThrownBy(() -> authenticationManager.authenticate(authentication));
  }

}
